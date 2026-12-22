# SPDX-License-Identifier: GPL-3.0-or-later
# shellcheck shell=bash

[[ $- == *i* ]] || return 0
(( BASH_SUBSHELL == 0 )) || return 0
if [[ -n ${GNOME_TERMINAL_SCREEN-} ]]; then
    __termrecall_adapter="gnome-terminal"
elif [[ -n ${KITTY_WINDOW_ID-} ]]; then
    __termrecall_adapter="kitty"
elif [[ -n ${GHOSTTY_RESOURCES_DIR-} ]]; then
    __termrecall_adapter="ghostty"
elif [[ -n ${XFCE4_TERMINAL-} ]]; then
    __termrecall_adapter="xfce4-terminal"
elif [[ -n ${KONSOLE_DBUS_SERVICE-} ]]; then
    __termrecall_adapter="konsole"
else
    return 0
fi
[[ -z ${SSH_CONNECTION-}${SSH_CLIENT-}${SSH_TTY-} ]] || return 0
[[ -r /proc/$PPID/comm ]] || return 0
IFS= read -r __termrecall_parent </proc/$PPID/comm || return 0
[[ $__termrecall_parent != bash ]] || return 0
unset __termrecall_parent

if [[ ${__termrecall_installed-} == 1 ]]; then
    return 0
fi
__termrecall_busy=1

__termrecall_json_string() {
    local value=${1-}
    [[ $value != *[$'\001'-$'\037']* && $value != *$'\177'* ]] || return 1
    value=${value//\\/\\\\}
    value=${value//\"/\\\"}
    REPLY=$value
}

# Tab title and terminal profile. The terminal cannot report either back (see
# docs on feasibility), so the hook records what it knows itself: a title the
# user set with termrecall_title and values handed over by a restore launch.
__termrecall_title=
__termrecall_profile=
__termrecall_meta_dirty=0
# ${__termrecall_title} is expanded by Bash's prompt expansion, which does not
# re-scan the value, so title text can never run as a command substitution.
__termrecall_title_suffix='\[\e]0;${__termrecall_title}\a\]'

# Check one untrusted text value into REPLY: no control characters (C0, DEL,
# C1 as UTF-8) so it cannot end an OSC string early, at most 256 bytes and not
# blank. The service independently validates the character and length limits.
__termrecall_clean_text() {
    local value=${1-}
    local LC_ALL=C
    [[ $value != *[$'\001'-$'\037']* && $value != *$'\177'* ]] || return 1
    [[ $value != *$'\302'[$'\200'-$'\237']* ]] || return 1
    ((${#value} <= 256)) || return 1
    [[ $value == *[![:space:]]* ]] || return 1
    REPLY=$value
}

termrecall_title() {
    if [[ ${__termrecall_adapter-} != gnome-terminal ]]; then
        return 2
    fi
    local title="$*"
    if (($# == 0)); then
        PS1=${PS1%"$__termrecall_title_suffix"}
        __termrecall_title=
    elif (( ${#title} <= 64 )) && __termrecall_clean_text "$title"; then
        __termrecall_title=$REPLY
    else
        builtin printf 'termrecall_title: title must be printable text\n' >&2
        return 2
    fi
    __termrecall_meta_dirty=1
    return 0
}

__termrecall_adopt_restore() {
    [[ ${__termrecall_adapter-} == gnome-terminal ]] || return 0
    if [[ -n ${TERMRECALL_RESTORE_TITLE-} ]] && __termrecall_clean_text "$TERMRECALL_RESTORE_TITLE"; then
        __termrecall_title=$REPLY
        __termrecall_meta_dirty=1
    fi
    if [[ -n ${TERMRECALL_RESTORE_PROFILE-} ]] && __termrecall_clean_text "$TERMRECALL_RESTORE_PROFILE"; then
        __termrecall_profile=$REPLY
        __termrecall_meta_dirty=1
    fi
    unset TERMRECALL_RESTORE_TITLE TERMRECALL_RESTORE_PROFILE
}

__termrecall_sync_meta() {
    local title profile
    if [[ -n $__termrecall_title && $PS1 != *"$__termrecall_title_suffix" ]]; then
        PS1+=$__termrecall_title_suffix
    fi
    [[ $__termrecall_meta_dirty == 1 ]] || return 0
    __termrecall_json_string "$__termrecall_title" || return 0
    title=$REPLY
    __termrecall_json_string "$__termrecall_profile" || return 0
    profile=$REPLY
    __termrecall_queue "{\"schema_version\":1,\"type\":\"tab_meta\",\"shell_id\":\"$TERMRECALL_SHELL_ID\",\"title\":\"$title\",\"profile\":\"$profile\"}"
    __termrecall_meta_dirty=0
}

__termrecall_queue() {
    local frame=${1-} length
    local LC_ALL=C
    length=${#frame}
    [[ -n ${TERMRECALL_BRIDGE_FD-} && $length -lt 4096 ]] || return 0
    if ! { builtin printf '%s\n' "$frame" >&"$TERMRECALL_BRIDGE_FD"; } 2>/dev/null; then
        { exec {TERMRECALL_BRIDGE_FD}>&-; } 2>/dev/null || :
        unset TERMRECALL_BRIDGE_FD
    fi
    return 0
}

__termrecall_start_bridge() {
    local socket boot_id stat start_time
    local -a stat_fields
    [[ -z ${TERMRECALL_BRIDGE_PID-} ]] || return 0
    TERMRECALL_SHELL_ID="shell-$(< /proc/sys/kernel/random/uuid)"
    TERMRECALL_SHELL_ID=${TERMRECALL_SHELL_ID//-/}
    TERMRECALL_COMMAND_SEQUENCE=0
    export TERMRECALL_SHELL_ID
    boot_id=$(< /proc/sys/kernel/random/boot_id) || return 0
    stat=$(< "/proc/$$/stat") || return 0
    stat=${stat##*) }
    read -r -a stat_fields <<<"$stat"
    start_time=${stat_fields[19]-}
    [[ $start_time =~ ^[0-9]+$ ]] || return 0
    socket=${TERMRECALL_SOCKET:-${XDG_RUNTIME_DIR:?}/termrecall/service.sock}
    TERMRECALL_BRIDGE_PROGRAM=${TERMRECALL_BRIDGE_PROGRAM:-termrecall-bridge}
    TERMRECALL_NONBLOCK_PROGRAM=${TERMRECALL_NONBLOCK_PROGRAM:-termrecall-nonblock}
    coproc TERMRECALL_BRIDGE {
        # The bridge follows the input pipe. Shell interrupts must not stop it.
        trap '' HUP INT
        exec "$TERMRECALL_BRIDGE_PROGRAM" --socket "$socket" \
            --shell-id "$TERMRECALL_SHELL_ID" --boot-id "$boot_id" \
            --pid "$$" --start-time "$start_time" \
            --adapter "$__termrecall_adapter"
    }
    TERMRECALL_BRIDGE_FD=${TERMRECALL_BRIDGE[1]}
    if ! "$TERMRECALL_NONBLOCK_PROGRAM" <&"$TERMRECALL_BRIDGE_FD"; then
        { exec {TERMRECALL_BRIDGE_FD}>&-; } 2>/dev/null || :
        kill "$TERMRECALL_BRIDGE_PID" 2>/dev/null || :
        unset TERMRECALL_BRIDGE_FD TERMRECALL_BRIDGE_PID
        return 0
    fi
    return 0
}

# Bash keeps space-prefixed lines out of history when HISTCONTROL has
# ignorespace or ignoreboth; keep them out of recovery too.  Such a line does
# not advance the history number, while a duplicate (ignoredups) repeats the
# previous entry's text, so only a non-advancing, non-duplicate line is skipped.
__termrecall_history_skips() {
    local command=${1-} entry number text
    [[ ${HISTCONTROL-} == *ignorespace* || ${HISTCONTROL-} == *ignoreboth* ]] || return 1
    [[ -o history ]] || return 1
    entry=$(HISTTIMEFORMAT= builtin history 1 2>/dev/null) || return 1
    [[ $entry =~ ^[[:space:]]*([0-9]+)[*[:space:]]+(.*)$ ]] || return 1
    number=${BASH_REMATCH[1]} text=${BASH_REMATCH[2]}
    if [[ $number != "${__termrecall_history_number-}" ]]; then
        __termrecall_history_number=$number
        return 1
    fi
    [[ -n $command && $text == *"$command"* ]] && return 1
    return 0
}

__termrecall_preexec() {
    local prior_status=$? command=${1:-$BASH_COMMAND} escaped frame
    [[ ${__termrecall_busy-} != 1 ]] || return "$prior_status"
    __termrecall_busy=1
    if [[ $command == exit || $command == exit\ * || $command == logout || $command == logout\ * ]]; then
        if [[ ${__termrecall_explicit_exit_sent-} != 1 ]]; then
            frame="{\"schema_version\":1,\"type\":\"explicit_exit\",\"shell_id\":\"$TERMRECALL_SHELL_ID\"}"
            __termrecall_queue "$frame"
            __termrecall_explicit_exit_sent=1
        fi
    elif [[ -n ${__termrecall_active_sequence-} ]]; then
        :
    elif [[ $command == [[:space:]]* ]] && [[ ${HISTCONTROL-} == *ignorespace* || ${HISTCONTROL-} == *ignoreboth* ]]; then
        :
    elif __termrecall_history_skips "$command"; then
        :
    elif ((${#command} > 0 && ${#command} <= 3072)) && __termrecall_json_string "$command"; then
        escaped=$REPLY
        ((TERMRECALL_COMMAND_SEQUENCE++))
        __termrecall_active_sequence=$TERMRECALL_COMMAND_SEQUENCE
        export TERMRECALL_ACTIVE_COMMAND=$__termrecall_active_sequence
        frame="{\"schema_version\":1,\"type\":\"command_started\",\"shell_id\":\"$TERMRECALL_SHELL_ID\",\"command_sequence\":$TERMRECALL_COMMAND_SEQUENCE,\"command\":\"$escaped\"}"
        __termrecall_queue "$frame"
    fi
    __termrecall_busy=0
    return "$prior_status"
}

__termrecall_prompt() {
    local prior_status=$? cwd escaped frame
    if [[ ${__termrecall_busy-} == 1 ]]; then
        return "$prior_status"
    fi
    __termrecall_busy=1
    if [[ -n ${__termrecall_active_sequence-} ]]; then
        frame="{\"schema_version\":1,\"type\":\"command_finished\",\"shell_id\":\"$TERMRECALL_SHELL_ID\",\"command_sequence\":$__termrecall_active_sequence,\"exit_status\":$prior_status}"
        __termrecall_queue "$frame"
        unset __termrecall_active_sequence TERMRECALL_ACTIVE_COMMAND
    fi
    cwd=$PWD
    if ((${#cwd} <= 768)) && __termrecall_json_string "$cwd"; then
        escaped=$REPLY
        frame="{\"schema_version\":1,\"type\":\"prompt_ready\",\"shell_id\":\"$TERMRECALL_SHELL_ID\",\"cwd\":\"$escaped\"}"
        __termrecall_queue "$frame"
    fi
    __termrecall_sync_meta
    __termrecall_busy=0
    return "$prior_status"
}

__termrecall_debug_trap() {
    local function_status=$? command=$BASH_COMMAND
    if [[ ${__termrecall_busy-} == 1 ]]; then
        return "$function_status"
    fi
    command=${1:-$command}
    local prior_status=${2:-$function_status} prior_debug_status=0
    trap - DEBUG
    if [[ -n ${__termrecall_previous_debug-} ]]; then
        __termrecall_busy=1
        (exit "$prior_status")
        eval -- "$__termrecall_previous_debug"
        prior_debug_status=$?
    else
        __termrecall_busy=1
    fi
    trap '__termrecall_debug_trap' DEBUG
    if ((prior_debug_status == 0)); then
        case $command in
            __termrecall_*|termrecall_uninstall*|termrecall_title|termrecall_title\ *) ;;
            *)
                if [[ $command == exit || $command == exit\ * || $command == logout || $command == logout\ * ]]; then
                    if [[ ${__termrecall_explicit_exit_sent-} != 1 ]]; then
                        __termrecall_queue "{\"schema_version\":1,\"type\":\"explicit_exit\",\"shell_id\":\"$TERMRECALL_SHELL_ID\"}"
                        __termrecall_explicit_exit_sent=1
                    fi
                elif [[ -n ${__termrecall_active_sequence-} ]] || __termrecall_history_skips "$command"; then
                    :
                elif ((${#command} > 0 && ${#command} <= 3072)) && __termrecall_json_string "$command"; then
                    ((TERMRECALL_COMMAND_SEQUENCE++))
                    __termrecall_active_sequence=$TERMRECALL_COMMAND_SEQUENCE
                    export TERMRECALL_ACTIVE_COMMAND=$__termrecall_active_sequence
                    __termrecall_queue "{\"schema_version\":1,\"type\":\"command_started\",\"shell_id\":\"$TERMRECALL_SHELL_ID\",\"command_sequence\":$TERMRECALL_COMMAND_SEQUENCE,\"command\":\"$REPLY\"}"
                fi
                ;;
        esac
    fi
    trap - DEBUG
    __termrecall_busy=0
    trap '__termrecall_debug_trap' DEBUG
    return "$prior_debug_status"
}

__termrecall_exit_trap() {
    local prior_status=$?
    __termrecall_busy=1
    if [[ -n ${__termrecall_previous_exit-} ]]; then
        (exit "$prior_status")
        eval -- "$__termrecall_previous_exit"
    fi
    __termrecall_busy=0
    return "$prior_status"
}

__termrecall_prompt_dispatch() {
    local prior_status=$? callback
    __termrecall_busy=1
    if declare -p __termrecall_previous_prompt >/dev/null 2>&1; then
        if [[ $(declare -p __termrecall_previous_prompt 2>/dev/null) == 'declare -a'* ]]; then
            for callback in "${__termrecall_previous_prompt[@]}"; do
                eval -- "$callback"
            done
        elif [[ -n $__termrecall_previous_prompt ]]; then
            eval -- "$__termrecall_previous_prompt"
        fi
    fi
    __termrecall_busy=0
    return "$prior_status"
}

termrecall_uninstall() {
    local prior_status=$?
    if declare -p __termrecall_previous_prompt >/dev/null 2>&1; then
        if [[ $(declare -p __termrecall_previous_prompt 2>/dev/null) == 'declare -a'* ]]; then
            PROMPT_COMMAND=("${__termrecall_previous_prompt[@]}")
        else
            PROMPT_COMMAND=$__termrecall_previous_prompt
        fi
    else
        unset PROMPT_COMMAND
    fi
    if [[ -n ${__termrecall_previous_debug_declaration-} ]]; then
        eval -- "$__termrecall_previous_debug_declaration"
    else
        trap - DEBUG
    fi
    if [[ -n ${__termrecall_previous_exit_declaration-} ]]; then
        eval -- "$__termrecall_previous_exit_declaration"
    else
        trap - EXIT
    fi
    if [[ -n ${TERMRECALL_BRIDGE_FD-} ]]; then
        { exec {TERMRECALL_BRIDGE_FD}>&-; } 2>/dev/null || :
    fi
    if [[ -n ${TERMRECALL_BRIDGE_PID-} ]]; then
        kill "$TERMRECALL_BRIDGE_PID" 2>/dev/null || :
    fi
    PS1=${PS1%"$__termrecall_title_suffix"}
    unset -f termrecall_title
    unset TERMRECALL_BRIDGE_FD TERMRECALL_BRIDGE_PID __termrecall_installed TERMRECALL_SHELL_ID TERMRECALL_ACTIVE_COMMAND
    return "$prior_status"
}

__termrecall_previous_debug_declaration=$(trap -p DEBUG)
__termrecall_previous_exit_declaration=$(trap -p EXIT)
__termrecall_previous_debug=
__termrecall_previous_exit=
if [[ -n $__termrecall_previous_debug_declaration ]]; then
    eval "set -- ${__termrecall_previous_debug_declaration#trap -- }"
    __termrecall_previous_debug=$1
fi
if [[ -n $__termrecall_previous_exit_declaration ]]; then
    eval "set -- ${__termrecall_previous_exit_declaration#trap -- }"
    __termrecall_previous_exit=$1
fi
if declare -p PROMPT_COMMAND >/dev/null 2>&1; then
    if [[ $(declare -p PROMPT_COMMAND) == 'declare -a'* ]]; then
        __termrecall_previous_prompt=("${PROMPT_COMMAND[@]}")
    else
        __termrecall_previous_prompt=$PROMPT_COMMAND
    fi
    PROMPT_COMMAND=(__termrecall_prompt_dispatch __termrecall_prompt)
else
    PROMPT_COMMAND=(__termrecall_prompt)
fi

__termrecall_adopt_restore
__termrecall_history_skips "" || :
__termrecall_start_bridge
if [[ -n ${TERMRECALL_BRIDGE_FD-} ]]; then
    __termrecall_installed=1
    trap '__termrecall_debug_trap' DEBUG
    trap '__termrecall_exit_trap' EXIT
    __termrecall_busy=0
else
    termrecall_uninstall
fi
