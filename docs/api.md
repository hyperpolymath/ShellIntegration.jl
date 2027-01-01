<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# API reference

Every name exported by `ShellIntegration` (10 names, as declared in
`src/ShellIntegration.jl`). Anything not listed here is internal.

## Functions

### `run_pwsh(script::String) -> String`

Execute a PowerShell Core (`pwsh`) script and return its standard output.
Requires `pwsh` to be available in the system `PATH`. Throws
`ErrorException` if `pwsh` is not found or the script fails.

### `exec_safe(cmd::Cmd) -> Base.Process`

Execute a system command after checking it against the internal
`DANGEROUS_PATTERNS` blocklist (recursive/root `rm`, `mkfs`, raw-device
`dd`, world-writable recursive `chmod`, fork bomb, block-device overwrite,
pipe-to-shell downloads). This guards against accidents. It is a list of
known bad commands, not a security boundary: the same effect can be
written in other ways. Do not rely on it to contain untrusted commands.

### `start_valence_shell(; capabilities=[CAP_READ, CAP_NETWORK_OUT], root="/", prompt="valence> ", timeout_seconds=300, input=nothing, noninteractive=false)`

Run commands limited by `capabilities`. With `input`, run that one line
and return its output as a `String`. Otherwise start an interactive
session, which ends at `exit`, `quit`, end of input or the time limit,
and return `nothing`.

No line reaches a system shell. Pipes, redirection, `;`, `&&`, variables,
wildcards and command substitution are refused. File and environment
commands run inside Julia and accept only the options in the README;
`cp`, `mv` and `mkdir` never overwrite. `/proc`, `/sys` and `/dev` are
not available to file commands. `root` limits file commands to one
directory. `timeout_seconds` also stops a program that is still running.

## Capabilities

`Capability` is an enum; its values are exported individually:

| Name | Allows |
|---|---|
| `CAP_READ` | Read files and directories (`cat`, `ls`, `head`, `tail`, `wc`, `grep`, `find`) |
| `CAP_WRITE` | Create, copy and move files (`mkdir`, `touch`, `cp`, `mv`; never overwrite) |
| `CAP_NETWORK_OUT` | Outbound network (`curl`, `ping`, `dig`, `nslookup`) |
| `CAP_NETWORK_IN` | Inbound network (listen, `nc -l`) |
| `CAP_EXEC` | Run any program directly; no other limit is left |
| `CAP_ENV` | Read environment variables (`env`, `printenv`) |
