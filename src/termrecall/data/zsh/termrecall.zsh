# SPDX-License-Identifier: GPL-3.0-or-later
# TermRecall capture for an interactive, top-level Zsh.  Keep all capture in
# this file: the bridge and the authenticated service protocol are shell-neutral.

# Sourcing is side-effect free outside an eligible interactive shell.
if [[ -o interactive ]] && [[ ${ZSH_SUBSHELL:-0} == 0 ]] && [[ -z ${__termrecall_zsh_inactive-} ]]; then
    typeset -g __termrecall_zsh_inactive=1

    __termrecall_zsh_supported_terminal() {
        [[ -z ${SSH_CONNECTION-} && -z ${SSH_CLIENT-} && -z ${SSH_TTY-} ]] || return 1
        [[ -z ${TMUX-} && -z ${ZELLIJ-} && -z ${ZELLIJ_SESSION_NAME-} && -z ${STY-} ]] || return 1
        local parent_name=
        [[ -r /proc/$PPID/comm ]] && IFS= read -r parent_name < /proc/$PPID/comm
        [[ $parent_name != zsh ]] || return 1
        local -a adapters=()
        [[ -n ${GNOME_TERMINAL_SCREEN-} ]] && adapters+=(gnome-terminal)
        [[ -n ${KITTY_WINDOW_ID-} ]] && adapters+=(kitty)
        [[ -n ${GHOSTTY_RESOURCES_DIR-} ]] && adapters+=(ghostty)
        [[ -n ${XFCE4_TERMINAL-} ]] && adapters+=(xfce4-terminal)
        [[ -n ${KONSOLE_DBUS_SERVICE-} ]] && adapters+=(konsole)
        (( ${#adapters} == 1 )) || return 1
        [[ -z ${TERMRECALL_ADAPTER-} || $TERMRECALL_ADAPTER == "$adapters[1]" ]] || return 1
        typeset -g __termrecall_zsh_adapter=$adapters[1]
    }

    if [[ -z ${__termrecall_zsh_installed-} ]] && __termrecall_zsh_supported_terminal; then
        typeset -g __termrecall_zsh_installed=1

        # Capture the status of the completed foreground command before any
        # capture bookkeeping.  These functions are appended to Zsh's native
        # hook arrays rather than replacing any existing functions.
        __termrecall_precmd() {
            local __termrecall_status=$?
            local __termrecall_cwd=$PWD
            unset __termrecall_zsh_explicit_exit
            if [[ -n ${__termrecall_active_sequence-} ]]; then
                __termrecall_queue "{\"schema_version\":1,\"type\":\"command_finished\",\"shell_id\":\"$TERMRECALL_SHELL_ID\",\"command_sequence\":$__termrecall_active_sequence,\"exit_status\":$__termrecall_status}"
                unset __termrecall_active_sequence
            fi
            if [[ $__termrecall_zsh_cwd != "$__termrecall_cwd" ]]; then
                __termrecall_cwd_changed "$__termrecall_cwd"
            fi
            __termrecall_prompt "$__termrecall_cwd"
            return $__termrecall_status
        }

        __termrecall_preexec() {
            setopt localoptions extendedglob
            # $1 is the command line as typed.  Do not let a literal shell
            # exit become a foreground command which would require a finish.
            if [[ $1 == (exit|logout)([[:blank:]]##[0-9]##|)[[:blank:]]# ]]; then
                typeset -g __termrecall_zsh_explicit_exit=1
                return 0
            fi
            (( TERMRECALL_COMMAND_SEQUENCE++ ))
            typeset -g __termrecall_active_sequence=$TERMRECALL_COMMAND_SEQUENCE
            typeset -g __termrecall_zsh_command=$1
            __termrecall_json_string "$__termrecall_zsh_command" || {
                unset __termrecall_active_sequence
                return 0
            }
            # The frame is built without its closing brace: both branches below
            # append exactly one, so a frame is never sent with two.
            local __termrecall_frame="{\"schema_version\":1,\"type\":\"command_started\",\"shell_id\":\"$TERMRECALL_SHELL_ID\",\"command_sequence\":$__termrecall_active_sequence,\"command\":$TERMRECALL_JSON_RESULT"
            # The third preexec argument includes aliases. Replay requires
            # the same literal external command on both sides of expansion.
            if __termrecall_zsh_argv "$__termrecall_zsh_command"; then
                local __termrecall_typed_argv=$TERMRECALL_JSON_ARRAY
                if __termrecall_zsh_argv "${3-}" &&
                        [[ $TERMRECALL_JSON_ARRAY == "$__termrecall_typed_argv" ]]; then
                    local __termrecall_argv_frame="$__termrecall_frame,\"argv\":$TERMRECALL_JSON_ARRAY}"
                    if (( ${#__termrecall_argv_frame} < 4096 )); then
                        __termrecall_queue "$__termrecall_argv_frame"
                        export TERMRECALL_ACTIVE_COMMAND=$__termrecall_active_sequence
                        return 0
                    fi
                fi
            fi
            __termrecall_queue "$__termrecall_frame}"
            export TERMRECALL_ACTIVE_COMMAND=$__termrecall_active_sequence
            return 0
        }

        __termrecall_chpwd() {
            local __termrecall_cwd=$PWD
            __termrecall_cwd_changed "$__termrecall_cwd"
            return 0
        }

        __termrecall_zsh_exit() {
            local __termrecall_status=$?
            # Wait until Zsh accepts the literal exit. Let the bridge drain
            # this last event when the shell closes the pipe on exit.
            if [[ -n ${__termrecall_zsh_explicit_exit-} ]]; then
                __termrecall_queue "{\"schema_version\":1,\"type\":\"explicit_exit\",\"shell_id\":\"$TERMRECALL_SHELL_ID\"}"
            fi
            unset TERMRECALL_ACTIVE_COMMAND
            return $__termrecall_status
        }

        # The queue uses builtins only and is never on a foreground command's
        # critical path for longer than a nonblocking write.  A failed write
        # disables this shell's capture rather than retrying at every prompt.
        __termrecall_json_string() {
            local value=${1-}
            if [[ $value == *[$'\x00'-$'\x1f'$'\x7f']* ]]; then
                return 1
            fi
            value=${value//\\/\\\\}
            value=${value//\"/\\\"}
            typeset -g TERMRECALL_JSON_RESULT="\"$value\""
            return 0
        }

        __termrecall_queue() {
            local frame=${1-}
            local LC_ALL=C
            [[ -n ${TERMRECALL_BRIDGE_FD-} ]] || return 0
            (( ${#frame} < 4096 )) || return 0
            builtin print -r -u "$TERMRECALL_BRIDGE_FD" -- "$frame" 2>/dev/null || {
                { exec {TERMRECALL_BRIDGE_FD}>&-; } 2>/dev/null
                unset TERMRECALL_BRIDGE_FD
                return 0
            }
            return 0
        }

        # Derive the words Zsh would execute for one line.  ${(z)} splits the
        # line the way the shell splits it and ${(@Q)} removes one level of
        # quoting, so empty arguments and arguments with spaces survive.  No
        # expansion is performed: a word that would expand is reported as it
        # was typed, and the service refuses it because it cannot prove the
        # executed words.
        __termrecall_zsh_argv() {
            local line=${1-}
            local -a words
            local -a argv
            (( ${#line} )) || return 1
            words=(${(z)line}) || return 1
            (( ${#words} )) || return 1
            argv=("${(@Q)words}") || return 1
            # Match the bridge's MAX_ARGV_ITEMS limit so a large argv still
            # produces the ordinary command_started frame.
            (( ${#argv} >= 1 && ${#argv} <= 64 )) || return 1
            local executable=${argv[1]}
            builtin zmodload -i zsh/parameter || return 1
            (( ! ${+functions[$executable]} && ! ${+builtins[$executable]} )) || return 1
            builtin whence -p -- "$executable" >/dev/null || return 1
            __termrecall_json_array "${argv[@]}" || return 1
            return 0
        }

        __termrecall_json_array() {
            local -a items
            items=("$@")
            (( ${#items} )) || return 1
            local result='['
            local separator=''
            local item
            for item in "${items[@]}"; do
                __termrecall_json_string "$item" || return 1
                result+="${separator}${TERMRECALL_JSON_RESULT}"
                separator=','
            done
            result+=']'
            typeset -g TERMRECALL_JSON_ARRAY=$result
            return 0
        }

        __termrecall_cwd_changed() {
            __termrecall_json_string "${1-}" || return 0
            typeset -g __termrecall_zsh_cwd=${1-}
            __termrecall_queue "{\"schema_version\":1,\"type\":\"cwd_changed\",\"shell_id\":\"$TERMRECALL_SHELL_ID\",\"cwd\":$TERMRECALL_JSON_RESULT}"
        }

        __termrecall_prompt() {
            local __termrecall_cwd=${1-$PWD}
            __termrecall_json_string "$__termrecall_cwd" || return 0
            __termrecall_queue "{\"schema_version\":1,\"type\":\"prompt_ready\",\"shell_id\":\"$TERMRECALL_SHELL_ID\",\"cwd\":$TERMRECALL_JSON_RESULT}"
            unset TERMRECALL_ACTIVE_COMMAND
        }

        __termrecall_start_bridge() {
            setopt localoptions extendedglob
            [[ -z ${TERMRECALL_BRIDGE_PID-} ]] || return 0
            local helper=${TERMRECALL_NONBLOCK_PROGRAM:-termrecall-nonblock}
            local bridge_program=${TERMRECALL_BRIDGE_PROGRAM:-termrecall-bridge}
            local socket=${TERMRECALL_SOCKET-}
            if [[ -z $socket && ${XDG_RUNTIME_DIR-} == /* ]]; then
                socket=$XDG_RUNTIME_DIR/termrecall/service.sock
            fi
            [[ $socket == /* ]] || return 0
            command -v -- "$helper" >/dev/null || return 0
            command -v -- "$bridge_program" >/dev/null || return 0
            local shell_id boot_id stat_line stat_start
            local -a proc_stat
            shell_id=$(command tr -d -c 'a-f0-9' < /proc/sys/kernel/random/uuid) || return 0
            [[ ${#shell_id} == 32 ]] || return 0
            [[ -r /proc/sys/kernel/random/boot_id && -r /proc/$$/stat ]] || return 0
            IFS= read -r boot_id < /proc/sys/kernel/random/boot_id || return 0
            IFS= read -r stat_line < /proc/$$/stat || return 0
            IFS=' ' read -r -A proc_stat <<< "${stat_line##*) }"
            stat_start=${proc_stat[20]-}
            [[ $boot_id == [0-9a-f-](#c36) && $stat_start == <-> && $stat_start -gt 0 ]] || return 0
            export TERMRECALL_SHELL_ID=$shell_id
            typeset -g TERMRECALL_COMMAND_SEQUENCE=0
            typeset -g __termrecall_zsh_cwd=$PWD

            # Zsh's coproc is the equivalent of the Bash helper's persistent
            # pipe. Zsh connects the coprocess stdin to the pipe automatically.
            # The internal job must be disowned: otherwise an ordinary first
            # `exit` warns about running jobs and leaves the user at the prompt.
            coproc {
                trap '' HUP
                exec "$bridge_program" --socket "$socket" --shell-id "$shell_id" \
                    --boot-id "$boot_id" --pid "$$" --start-time "$stat_start" \
                    --shell-kind zsh --adapter "$__termrecall_zsh_adapter"
            } 2>/dev/null
            typeset -g TERMRECALL_BRIDGE_PID=$!
            if [[ -z ${TERMRECALL_BRIDGE_PID-} ]]; then
                unset TERMRECALL_SHELL_ID
                return 0
            fi
            builtin disown 2>/dev/null
            typeset -g TERMRECALL_BRIDGE_FD=
            { exec {TERMRECALL_BRIDGE_FD}>&p; } 2>/dev/null || {
                unset TERMRECALL_BRIDGE_FD TERMRECALL_BRIDGE_PID
                return 0
            }
            if ! command "$helper" <&"$TERMRECALL_BRIDGE_FD"; then
                __termrecall_zsh_close_bridge
            fi
            return 0
        }

        __termrecall_zsh_close_bridge() {
            if [[ -n ${TERMRECALL_BRIDGE_FD-} ]]; then
                { exec {TERMRECALL_BRIDGE_FD}>&-; } 2>/dev/null
                unset TERMRECALL_BRIDGE_FD
            fi
            if [[ -n ${TERMRECALL_BRIDGE_PID-} ]]; then
                # A disowned coprocess is not waitable.  TERM is only sent to
                # the bridge PID saved by this shell, never a process group.
                builtin kill -TERM "$TERMRECALL_BRIDGE_PID" 2>/dev/null
                unset TERMRECALL_BRIDGE_PID
            fi
        }

        __termrecall_zsh_uninstall() {
            local -a kept
            local hook
            for hook in "${precmd_functions[@]}"; do
                [[ $hook == __termrecall_precmd ]] || kept+=("$hook")
            done
            precmd_functions=("${kept[@]}")
            kept=()
            for hook in "${preexec_functions[@]}"; do
                [[ $hook == __termrecall_preexec ]] || kept+=("$hook")
            done
            preexec_functions=("${kept[@]}")
            kept=()
            for hook in "${chpwd_functions[@]}"; do
                [[ $hook == __termrecall_chpwd ]] || kept+=("$hook")
            done
            chpwd_functions=("${kept[@]}")
            kept=()
            for hook in "${zshexit_functions[@]}"; do
                [[ $hook == __termrecall_zsh_exit ]] || kept+=("$hook")
            done
            zshexit_functions=("${kept[@]}")
            __termrecall_zsh_close_bridge
            unset __termrecall_zsh_installed __termrecall_zsh_explicit_exit
            unset TERMRECALL_ACTIVE_COMMAND TERMRECALL_SHELL_ID TERMRECALL_COMMAND_SEQUENCE
            unfunction __termrecall_precmd __termrecall_preexec __termrecall_chpwd \
                __termrecall_zsh_exit __termrecall_json_string __termrecall_json_array \
                __termrecall_queue __termrecall_zsh_argv \
                __termrecall_cwd_changed __termrecall_prompt __termrecall_start_bridge \
                __termrecall_zsh_close_bridge __termrecall_zsh_supported_terminal 2>/dev/null
            unfunction __termrecall_zsh_uninstall 2>/dev/null
        }

        # Add our callbacks after existing callbacks, retaining the arrays'
        # normal Zsh invocation order.  No existing hook is replaced or wrapped.
        if (( ! ${precmd_functions[(I)__termrecall_precmd]-0} )); then
            precmd_functions+=(__termrecall_precmd)
        fi
        if (( ! ${preexec_functions[(I)__termrecall_preexec]-0} )); then
            preexec_functions+=(__termrecall_preexec)
        fi
        if (( ! ${chpwd_functions[(I)__termrecall_chpwd]-0} )); then
            chpwd_functions+=(__termrecall_chpwd)
        fi
        if (( ! ${zshexit_functions[(I)__termrecall_zsh_exit]-0} )); then
            zshexit_functions+=(__termrecall_zsh_exit)
        fi
        __termrecall_start_bridge
        __termrecall_prompt "$PWD"
        if [[ -n ${GNOME_TERMINAL_SCREEN-} ]]; then
            __termrecall_restore_title='""'
            __termrecall_restore_profile='""'
            if [[ -n ${TERMRECALL_RESTORE_TITLE-} ]] && __termrecall_json_string "$TERMRECALL_RESTORE_TITLE"; then
                __termrecall_restore_title=$TERMRECALL_JSON_RESULT
            fi
            if [[ -n ${TERMRECALL_RESTORE_PROFILE-} ]] && __termrecall_json_string "$TERMRECALL_RESTORE_PROFILE"; then
                __termrecall_restore_profile=$TERMRECALL_JSON_RESULT
            fi
            unset TERMRECALL_RESTORE_TITLE TERMRECALL_RESTORE_PROFILE
            if [[ $__termrecall_restore_title != '""' || $__termrecall_restore_profile != '""' ]]; then
                __termrecall_queue "{\"schema_version\":1,\"type\":\"tab_meta\",\"shell_id\":\"$TERMRECALL_SHELL_ID\",\"title\":$__termrecall_restore_title,\"profile\":$__termrecall_restore_profile}"
            fi
            unset __termrecall_restore_title __termrecall_restore_profile
        fi
    fi
fi
