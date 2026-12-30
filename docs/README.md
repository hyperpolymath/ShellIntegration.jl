<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# ShellIntegration.jl documentation

ShellIntegration.jl bridges Julia with the wider operating system:

1. **PowerShell bridge**: `run_pwsh` runs a PowerShell Core (`pwsh`) script
   and returns its standard output. It needs `pwsh` on the system `PATH`.
2. **Valence shell**: `start_valence_shell` runs commands limited by
   capabilities. No line reaches a system shell: pipes, redirection, `;`,
   `&&`, variables, wildcards and command substitution are refused.
3. **Safety wrapper**: `exec_safe` refuses common destructive commands. It
   guards against accidents, not attackers.

These checks are guardrails, not an operating-system isolation boundary.
Valence does not defend against another process changing links while a
command runs, or against hard links that already point outside `root`.
To run untrusted programs, use a container or a separate user account.

## Example

```julia
using ShellIntegration

# Run one command that may only read, and only below one directory
start_valence_shell(; capabilities=[CAP_READ], root=pwd(), input="ls")

# Anything else is refused with an error
# start_valence_shell(; capabilities=[CAP_READ], input="ls; touch x")
```

## More

- [API reference](api.md): every exported name.
- `README.adoc` in the repository root: the capability/command table.
- `EXPLAINME.adoc`: each README claim with its evidence and caveats.
- `CHANGELOG.adoc`: what changed in each version, including the 0.2.0
  breaking security fix.

## Licence

Code is MPL-2.0; documentation is CC-BY-SA-4.0.
