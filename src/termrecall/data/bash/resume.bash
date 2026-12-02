# SPDX-License-Identifier: GPL-3.0-or-later
# Startup for an approved native resume in a capture-enabled terminal tab.
# Bash -is -- passes the directory, tool name and literal argv as parameters.
__termrecall_resume_args=("$@")
set --
if [[ -r ~/.bashrc ]]; then
    source ~/.bashrc
fi

__termrecall_launch_native() {
    # Job control is ready at the first prompt. Running the agent while sourcing
    # this file would put it in Bash's process group on Mint's Bash 5.2.
    PROMPT_COMMAND=("${PROMPT_COMMAND[@]:1}")
    local -a argv=("${__termrecall_resume_args[@]:2}")
    local directory=${__termrecall_resume_args[0]} tool=${__termrecall_resume_args[1]}
    unset __termrecall_resume_args
    unset -f __termrecall_launch_native
    builtin cd -- "$directory" || return 1
    if [[ ${__termrecall_installed-} == 1 ]]; then
        __termrecall_prompt
        __termrecall_preexec "$tool"
    fi
    command "${argv[@]}"
    if [[ ${__termrecall_installed-} == 1 ]]; then
        __termrecall_prompt
    fi
}
PROMPT_COMMAND=(__termrecall_launch_native "${PROMPT_COMMAND[@]}")
