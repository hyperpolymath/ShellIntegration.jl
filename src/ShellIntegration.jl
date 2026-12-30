# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Jonathan D.A. Jewell (hyperpolymath) <j.d.a.jewell@open.ac.uk>
#
# ShellIntegration.jl - PowerShell bridge, checked command execution, and a
# command shell limited by capabilities.

module ShellIntegration

export run_pwsh, start_valence_shell, exec_safe
export Capability, CAP_READ, CAP_WRITE, CAP_NETWORK_OUT, CAP_NETWORK_IN, CAP_EXEC, CAP_ENV

"""
    DANGEROUS_PATTERNS

Command patterns refused by `exec_safe`, and by the Valence shell when it has
`CAP_EXEC`. They catch common accidents. They are a list of known bad commands,
so they are not a security boundary: the same effect can be written in other ways.

Patterns are written to avoid over-blocking: a plain `rm /tmp/...` (no
flags) or `rm -f /tmp/...` (force on a single non-root file) is permitted;
recursive removes (`rm -r`, `rm -rf`, `rm -Rf` …) and any remove that
targets the filesystem root are blocked.
"""
const DANGEROUS_PATTERNS = Regex[
    # --- rm: recursive in any form ---
    # Short -r / -R / --recursive followed by whitespace (may combine with -f etc.)
    r"\brm\s+(?:-[a-zA-Z]*[rR][a-zA-Z]*\s+|--recursive[\s=])",
    # Combined short flags containing both r and f (any order, e.g. -rf, -fr, -Rf, -rvf, -Rfv …)
    r"\brm\s+-[a-zA-Z]*[rR][a-zA-Z]*[fF][a-zA-Z]*\s",
    r"\brm\s+-[a-zA-Z]*[fF][a-zA-Z]*[rR][a-zA-Z]*\s",
    # Two separate short-flag groups (e.g. `rm -r -f`, `rm -f -R`, `rm -R --force`)
    r"\brm\s+(?:-[a-zA-Z]+|--(?:recursive|force))\s+(?:-[a-zA-Z]+|--(?:recursive|force))\s",
    # --- rm: targeting the filesystem root specifically, with or without -f ---
    r"\brm\s+(?:-[a-zA-ZfFrRv]+\s+)?/\s*(?:$|[;&|>)])",
    # --- other destructive / escalation patterns ---
    r"\bmkfs\.",                                         # format filesystems
    r"\bdd\s+[^|;&>]*of=/dev/",                          # raw device writes
    r"\bchmod\s+(?:-[a-zA-Z]*R[a-zA-Z]*\b|--recursive\b)[^|;&>]*\b777\b",  # world-writable recursion (catches -R, -Rf, -fR, --recursive …)
    r":\(\)\s*\{\s*:\|\s*:\s*&\s*\}\s*;:",               # fork bomb
    r">\s*/dev/sd[a-z]",                                 # overwrite block devices
    r"\bcurl\b[^|;&>]*\|\s*(?:sudo\s+)?(?:ba)?sh\b",     # pipe curl to shell
    r"\bwget\b[^|;&>]*\|\s*(?:sudo\s+)?(?:ba)?sh\b",     # pipe wget to shell
]

"""
    run_pwsh(script::String) -> String

Execute a PowerShell Core (pwsh) script and return its standard output.
Requires `pwsh` to be available in the system PATH.

# Arguments
- `script`: the PowerShell script text to execute

# Returns
Standard output of the script as a String.

# Throws
- `ErrorException` if pwsh is not found or the script fails.
"""
function run_pwsh(script::String)
    cmd = `pwsh -NoProfile -NonInteractive -Command $script`
    return read(cmd, String)
end

"""
    exec_safe(cmd::Cmd) -> Base.Process

Execute a system command after checking it against `DANGEROUS_PATTERNS`. This
guards against accidents. Do not rely on it to contain untrusted commands.
Blocks known destructive commands (rm -rf, mkfs, dd to devices, fork bombs,
and piping downloads to shell).

# Throws
- `ErrorException` if the command matches a dangerous pattern.
"""
function exec_safe(cmd::Cmd)
    # Inspect argument text without display backticks/quotes, which can hide
    # end-of-command matches such as the root target in `rm -f /`.
    cmd_str = join(cmd, " ")
    if _is_dangerous(cmd_str)
        error("Unsafe command blocked: $cmd_str")
    end
    return run(cmd)
end

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

"""Check whether a command string matches any dangerous pattern."""
function _is_dangerous(cmd_str::String)
    for pattern in DANGEROUS_PATTERNS
        if occursin(pattern, cmd_str)
            return true
        end
    end
    return false
end

include("valence.jl")

end # module
