# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Jonathan D.A. Jewell (hyperpolymath) <j.d.a.jewell@open.ac.uk>
#
# Valence: a small command shell whose commands are limited by capabilities.
#
# No line ever reaches a system shell. `_parse_line` turns it into words and
# refuses shell operators. The file and environment commands are Julia
# functions, and every path they touch goes through `_existing` or `_new_path`.
# Network commands start one program, with arguments built here.

@enum Capability begin
    CAP_READ          # Read files and directories
    CAP_WRITE         # Create, copy and move files
    CAP_NETWORK_OUT   # Outbound network
    CAP_NETWORK_IN    # Inbound network (listen)
    CAP_EXEC          # Run any program: no restriction is left
    CAP_ENV           # Read environment variables
end

struct Session
    capabilities::Vector{Capability}
    root::String        # resolved; file commands cannot leave it
    dir::String         # where relative paths start
    deadline::Float64
end

# Kernel file systems expose environments, memory and devices of processes.
const KERNEL_PATHS = ("/proc", "/sys", "/dev")
const MAX_FILE_BYTES = 64 * 1024^2

# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

"""
    _parse_line(line) -> Vector{String}

Split a line into words using POSIX quoting rules. Everything a system shell
would treat as an operator, expansion or comment is an error, not a literal, so
a line never means less than it appears to.
"""
function _parse_line(line::AbstractString)
    isvalid(line) || error("DENIED: The line is not valid UTF-8.")
    words = String[]
    word = IOBuffer()
    started = false
    chars = collect(line)
    i = 1
    while i <= length(chars)
        c = chars[i]
        if c == ' ' || c == '\t'
            started && push!(words, String(take!(word)))
            started = false
        elseif iscntrl(c)
            error("DENIED: Control characters are not allowed.")
        elseif c == '\''
            started = true
            i += 1
            while i <= length(chars) && chars[i] != '\''
                iscntrl(chars[i]) && error("DENIED: Control characters are not allowed.")
                print(word, chars[i])
                i += 1
            end
            i <= length(chars) || error("DENIED: Unclosed single quote.")
        elseif c == '"'
            started = true
            i += 1
            while i <= length(chars) && chars[i] != '"'
                q = chars[i]
                iscntrl(q) && error("DENIED: Control characters are not allowed.")
                if q == '\\' && i < length(chars) && chars[i + 1] in ('\\', '"', '$', '`')
                    i += 1
                    q = chars[i]
                elseif q in ('$', '`')
                    error("DENIED: Expansion with '$q' is not supported.")
                end
                print(word, q)
                i += 1
            end
            i <= length(chars) || error("DENIED: Unclosed double quote.")
        elseif c == '\\'
            i < length(chars) || error("DENIED: Nothing follows the final backslash.")
            i += 1
            iscntrl(chars[i]) && error("DENIED: Control characters are not allowed.")
            started = true
            print(word, chars[i])
        elseif c in raw";&|<>()$`*?[]{}~#!"
            error("DENIED: Shell operator '$c' is not supported. Quote it to use it as text.")
        else
            started = true
            print(word, c)
        end
        i += 1
    end
    started && push!(words, String(take!(word)))
    return words
end

"""
    _options(args, flags; valued="") -> (flags, values, operands)

Separate single-letter options from operands. An option not listed is an error,
so a command only ever does what its handler was written to do.
"""
function _options(args, flags::String; valued::String="")
    seen = Set{Char}()
    values = Dict{Char,String}()
    operands = String[]
    i = 1
    while i <= length(args)
        arg = args[i]
        if arg == "--"
            append!(operands, args[i+1:end])
            break
        elseif startswith(arg, "-") && arg != "-"
            letters = arg[nextind(arg, 1):end]
            if length(letters) == 1 && only(letters) in valued
                i < length(args) || error("DENIED: Option $arg needs a value.")
                i += 1
                values[only(letters)] = args[i]
            else
                all(in(flags), letters) || error("DENIED: Option $arg is not supported.")
                union!(seen, letters)
            end
        else
            push!(operands, arg)
        end
        i += 1
    end
    return seen, values, operands
end

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

function _within(root::AbstractString, path::AbstractString)
    prefix = endswith(root, Base.Filesystem.path_separator) ? root :
             root * Base.Filesystem.path_separator
    return path == root || startswith(path, prefix)
end

# One message for "outside the root" and "does not exist", so that a caller
# cannot use it to find out which files exist outside the root.
_unavailable(shown) = error("DENIED: No such path in the shell's root: $shown")

function _check_real(s::Session, real::String, shown)
    _within(s.root, real) || _unavailable(shown)
    any(k -> _within(k, real), KERNEL_PATHS) &&
        error("DENIED: Kernel file systems are not available: $shown")
    return real
end

"""Resolve a path that exists, following every link, and check where it ends up."""
function _existing(s::Session, path::AbstractString)
    full = joinpath(s.dir, path)
    real = try
        realpath(full)
    catch
        _unavailable(path)
    end
    return _check_real(s, real, path)
end

"""
Resolve a path that is about to be created. Its directory must exist and is
resolved; the last part is used as it is. A link is refused even if it is
broken, because writing to it would create the file it points to.
"""
function _new_path(s::Session, path::AbstractString)
    full = joinpath(s.dir, rstrip(path, '/'))
    name = basename(full)
    name in ("", ".", "..") && error("DENIED: Not a usable name: $path")
    target = joinpath(_existing(s, dirname(full)), name)
    (ispath(target) || islink(target)) && error("Already exists: $path")
    return _check_real(s, target, path)
end

function _regular_file(s::Session, path::AbstractString)
    real = _existing(s, path)
    isfile(real) || error("Not a regular file: $path")
    filesize(real) <= MAX_FILE_BYTES || error("File is larger than $(MAX_FILE_BYTES) bytes: $path")
    return real
end

"""List `path` and everything below it as `(shown, real)`, without following links."""
function _walk(s::Session, path::AbstractString)
    found = Tuple{String,String}[]
    pending = [(String(path), _existing(s, path))]
    while !isempty(pending)
        time() < s.deadline || error("Timed out.")
        shown, real = pop!(pending)
        push!(found, (shown, real))
        (isdir(real) && !islink(real)) || continue
        names = try
            readdir(real)
        catch
            continue  # not readable
        end
        for name in reverse(names)
            child = joinpath(real, name)
            any(k -> _within(k, child), KERNEL_PATHS) && continue
            push!(pending, (joinpath(shown, name), child))
        end
    end
    return found
end

# ---------------------------------------------------------------------------
# Commands that run inside Julia: (session, arguments) -> output
# ---------------------------------------------------------------------------

_need(ok::Bool, usage) = ok || error("Usage: $usage")

function _cat(s, args)
    _, _, files = _options(args, "")
    _need(!isempty(files), "cat FILE...")
    return join(read(_regular_file(s, f), String) for f in files)
end

function _ls(s, args)
    flags, _, paths = _options(args, "a1")
    out = IOBuffer()
    for path in (isempty(paths) ? ["."] : paths)
        real = _existing(s, path)
        length(paths) > 1 && println(out, path, ":")
        names = isdir(real) ? readdir(real) : [path]
        for name in names
            (startswith(name, ".") && isdir(real) && !('a' in flags)) || println(out, name)
        end
    end
    return String(take!(out))
end

function _line_count(values)
    n = tryparse(Int, get(values, 'n', "10"))
    (n !== nothing && n >= 0) || error("DENIED: -n needs a whole number.")
    return n
end

function _head(s, args)
    _, values, files = _options(args, ""; valued="n")
    _need(length(files) == 1, "head [-n LINES] FILE")
    n = _line_count(values)
    return join(first(readlines(_regular_file(s, only(files)); keep=true), n))
end

function _tail(s, args)
    _, values, files = _options(args, ""; valued="n")
    _need(length(files) == 1, "tail [-n LINES] FILE")
    n = _line_count(values)
    return join(last(readlines(_regular_file(s, only(files)); keep=true), n))
end

function _wc(s, args)
    _, _, files = _options(args, "")
    _need(!isempty(files), "wc FILE...")
    out = IOBuffer()
    for f in files
        text = read(_regular_file(s, f), String)
        println(out, count(==('\n'), text), " ", length(split(text)), " ", sizeof(text), " ", f)
    end
    return String(take!(out))
end

function _grep(s, args)
    flags, _, operands = _options(args, "inrF")
    _need(length(operands) >= 2, "grep [-inrF] PATTERN PATH...")
    pattern = 'F' in flags ? join(_literal(c) for c in operands[1]) : operands[1]
    regex = try
        Regex(pattern, 'i' in flags ? "i" : "")
    catch
        error("DENIED: Not a valid pattern: $(operands[1])")
    end
    files = Tuple{String,String}[]
    for path in operands[2:end]
        if 'r' in flags
            append!(files, filter(f -> isfile(f[2]) && !islink(f[2]) &&
                                       filesize(f[2]) <= MAX_FILE_BYTES, _walk(s, path)))
        else
            push!(files, (path, _regular_file(s, path)))
        end
    end
    named = 'r' in flags || length(files) > 1
    out = IOBuffer()
    for (shown, real) in files
        time() < s.deadline || error("Timed out.")
        text = try
            read(real, String)
        catch
            'r' in flags && continue  # not readable
            rethrow()
        end
        isvalid(text) || continue     # binary
        for (number, line) in enumerate(eachsplit(chomp(text), '\n'))
            occursin(regex, line) || continue
            println(out, named ? "$shown:" : "", 'n' in flags ? "$number:" : "", line)
        end
    end
    return String(take!(out))
end

"""A regular expression that matches exactly the character `c`."""
_literal(c::Char) = isascii(c) && !isletter(c) && !isdigit(c) ? "\\" * c : string(c)

"""Turn a file name pattern with `*` and `?` into a regular expression."""
function _glob(pattern::AbstractString)
    body = join(c == '*' ? ".*" : c == '?' ? "." : _literal(c) for c in pattern)
    return Regex("\\A" * body * "\\z", "s")
end

function _find(s, args)
    usage = "find [PATH] [-name PATTERN]"
    rest = copy(args)
    path = isempty(rest) || startswith(rest[1], "-") ? "." : popfirst!(rest)
    _need(isempty(rest) || (length(rest) == 2 && rest[1] == "-name"), usage)
    pattern = isempty(rest) ? r"" : _glob(rest[2])
    return join(shown * "\n" for (shown, _) in _walk(s, path) if occursin(pattern, basename(shown)))
end

function _mkdir(s, args)
    flags, _, paths = _options(args, "p")
    _need(!isempty(paths), "mkdir [-p] DIRECTORY...")
    for path in paths
        if 'p' in flags
            parts = splitpath(joinpath(s.dir, path))
            for i in 2:length(parts)
                step = joinpath(parts[1:i])
                isdir(step) || mkdir(_new_path(s, step))
            end
            _existing(s, path)
        else
            mkdir(_new_path(s, path))
        end
    end
    return ""
end

function _touch(s, args)
    _, _, paths = _options(args, "")
    _need(!isempty(paths), "touch FILE...")
    for path in paths
        full = joinpath(s.dir, path)
        touch(ispath(full) ? _regular_file(s, path) : _new_path(s, path))
    end
    return ""
end

"""Where a copy or move should land: inside an existing directory, or a new path."""
function _destination(s::Session, source::AbstractString, target::AbstractString)
    full = joinpath(s.dir, target)
    return isdir(full) ? _new_path(s, joinpath(_existing(s, target), basename(source))) :
           _new_path(s, target)
end

function _cp(s, args)
    _, _, paths = _options(args, "")
    _need(length(paths) == 2, "cp FILE TARGET")
    source = _regular_file(s, paths[1])
    cp(source, _destination(s, source, paths[2]))
    return ""
end

function _mv(s, args)
    _, _, paths = _options(args, "")
    _need(length(paths) == 2, "mv PATH TARGET")
    source = _existing(s, paths[1])
    islink(joinpath(s.dir, rstrip(paths[1], '/'))) && error("DENIED: Links cannot be moved: $(paths[1])")
    source == s.root && error("DENIED: The shell's root cannot be moved.")
    target = _destination(s, source, paths[2])
    _within(source, target) && error("DENIED: Cannot move a directory into itself.")
    mv(source, target)
    return ""
end

function _env(s, args)
    _need(isempty(args), "env")
    return join("$k=$v\n" for (k, v) in sort!(collect(ENV); by=first))
end

function _printenv(s, args)
    _need(length(args) <= 1, "printenv [NAME]")
    isempty(args) && return _env(s, args)
    return haskey(ENV, only(args)) ? ENV[only(args)] * "\n" : ""
end

const BUILTINS = Dict{String,Tuple{Capability,Function}}(
    "cat" => (CAP_READ, _cat), "ls" => (CAP_READ, _ls),
    "head" => (CAP_READ, _head), "tail" => (CAP_READ, _tail),
    "wc" => (CAP_READ, _wc), "grep" => (CAP_READ, _grep), "find" => (CAP_READ, _find),
    "mkdir" => (CAP_WRITE, _mkdir), "touch" => (CAP_WRITE, _touch),
    "cp" => (CAP_WRITE, _cp), "mv" => (CAP_WRITE, _mv),
    "env" => (CAP_ENV, _env), "printenv" => (CAP_ENV, _printenv),
)

# ---------------------------------------------------------------------------
# Network commands: arguments -> the exact program and arguments to start
# ---------------------------------------------------------------------------

# Starts with a letter, digit or colon, so it can never be read as an option.
_host(name) = occursin(r"\A[A-Za-z0-9_:][A-Za-z0-9_.:-]*\z", name) ? name :
              error("DENIED: Not a host name or address: $name")

function _curl(args)
    flags, _, urls = _options(args, "IL")
    _need(length(urls) == 1, "curl [-I] [-L] URL")
    url = only(urls)
    occursin(r"\Ahttps?://[^\s]+\z"i, url) || error("DENIED: Only http and https URLs are supported: $url")
    # -q ignores ~/.curlrc, which could name files to read or write.
    argv = ["curl", "-q", "-sS", "-g", "--proto", "=http,https", "--proto-redir", "=http,https"]
    'I' in flags && push!(argv, "-I")
    'L' in flags && push!(argv, "-L")
    return append!(argv, ["--url", url])
end

function _ping(args)
    _, values, hosts = _options(args, ""; valued="c")
    _need(length(hosts) == 1, "ping [-c COUNT] HOST")
    n = tryparse(Int, get(values, 'c', "4"))
    (n !== nothing && 1 <= n <= 10) || error("DENIED: -c must be from 1 to 10.")
    return ["ping", Sys.iswindows() ? "-n" : "-c", string(n), _host(only(hosts))]
end

function _dig(args)
    _need(1 <= length(args) <= 2, "dig NAME [TYPE]")
    return ["dig"; _host.(args)]
end

function _nslookup(args)
    _need(1 <= length(args) <= 2, "nslookup NAME [SERVER]")
    return ["nslookup"; _host.(args)]
end

function _nc(args)
    flags, _, ports = _options(args, "l")
    _need('l' in flags && length(ports) == 1, "nc -l PORT")
    port = tryparse(Int, only(ports))
    (port !== nothing && 1 <= port <= 65535) || error("DENIED: Not a port number: $(only(ports))")
    return ["nc", "-l", string(port)]
end

const NETWORK_COMMANDS = Dict{String,Tuple{Capability,Function}}(
    "curl" => (CAP_NETWORK_OUT, _curl), "ping" => (CAP_NETWORK_OUT, _ping),
    "dig" => (CAP_NETWORK_OUT, _dig), "nslookup" => (CAP_NETWORK_OUT, _nslookup),
    "nc" => (CAP_NETWORK_IN, _nc),
)

# ---------------------------------------------------------------------------
# Running a line
# ---------------------------------------------------------------------------

"""
Stop a program and, except on Windows, everything it started. The program leads
its own process group, so a child cannot keep the output open and block us.
"""
function _stop(process::Base.Process, group)
    if Sys.iswindows()
        kill(process, Base.SIGKILL)
    else
        ccall(:kill, Cint, (Cint, Cint), -group, Base.SIGKILL)
    end
    return nothing
end

"""Start one program directly, with no input, and stop it at the deadline."""
function _run_program(s::Session, argv::Vector{String})
    out, err = IOBuffer(), IOBuffer()
    process = try
        run(pipeline(ignorestatus(Cmd(Cmd(argv); detach=true)); stdin=devnull, stdout=out, stderr=err); wait=false)
    catch e
        e isa Base.IOError || rethrow()
        error("Could not start: $(argv[1])")
    end
    expired = Ref(false)
    group = Sys.iswindows() ? 0 : getpid(process)
    timer = Timer(max(s.deadline - time(), 0.0)) do _
        expired[] = true
        _stop(process, group)
    end
    try
        wait(process)
    catch
        _stop(process, group)  # Ctrl-C
        rethrow()
    finally
        close(timer)
    end
    expired[] && error("Timed out: $(argv[1])")
    success(process) ||
        error("$(argv[1]) failed with status $(process.exitcode). $(strip(String(take!(err))))")
    return String(take!(out))
end

"""
    _execute(session, line) -> String

Run one line and return its output. Throws an `ErrorException` if the line is
malformed, needs a capability the session does not have, or fails.
"""
function _execute(s::Session, line::AbstractString)
    words = _parse_line(line)
    isempty(words) && return ""
    name, args = words[1], words[2:end]
    if CAP_EXEC in s.capabilities
        text = join(words, " ")
        _is_dangerous(text) && error("BLOCKED: Command matches a dangerous pattern: $text")
        return _run_program(s, words)
    end
    for table in (BUILTINS, NETWORK_COMMANDS)
        haskey(table, name) || continue
        capability, handler = table[name]
        capability in s.capabilities || error("DENIED: '$name' needs $capability.")
        return table === BUILTINS ? handler(s, args) : _run_program(s, handler(args))
    end
    error("DENIED: '$name' is not a Valence command. Running other programs needs CAP_EXEC.")
end

function _session(capabilities, root, timeout_seconds)
    real = realpath(root)
    whole = realpath("/")
    CAP_EXEC in capabilities && real != whole &&
        throw(ArgumentError("CAP_EXEC runs any program, so `root` cannot limit it. Use one or the other."))
    return Session(collect(Capability, capabilities), real, real == whole ? pwd() : real,
                   time() + timeout_seconds)
end

"""
    start_valence_shell(; capabilities=[CAP_READ, CAP_NETWORK_OUT], root="/",
                          prompt="valence> ", timeout_seconds=300,
                          input=nothing, noninteractive=false)

Run commands limited by `capabilities`. With `input`, run that one line and
return its output as a `String`. Otherwise start an interactive session, which
ends at `exit`, `quit`, end of input or the time limit, and return `nothing`.

# What limits a command
Lines are never passed to a system shell. Pipes, redirection, `;`, `&&`,
variables, wildcards and command substitution are refused. Each command accepts
only the options listed here:

| Capability | Commands |
|:-----------|:---------|
| `CAP_READ` | `cat`, `ls [-a1]`, `head [-n]`, `tail [-n]`, `wc`, `grep [-inrF]`, `find [PATH] [-name PATTERN]` |
| `CAP_WRITE` | `mkdir [-p]`, `touch`, `cp FILE TARGET`, `mv PATH TARGET`; these never overwrite |
| `CAP_NETWORK_OUT` | `curl [-I] [-L] URL`, `ping [-c]`, `dig NAME [TYPE]`, `nslookup NAME [SERVER]` |
| `CAP_NETWORK_IN` | `nc -l PORT` |
| `CAP_ENV` | `env`, `printenv [NAME]` |
| `CAP_EXEC` | any program, started directly |

# Arguments
- `root`: file commands cannot reach anything outside this directory, even
  through links. Relative paths start here, or in the current directory if
  `root` is `/`. `/proc`, `/sys` and `/dev` are never available.
- `timeout_seconds`: a program still running at the limit is killed. An
  interactive session checks the limit between lines.
- `noninteractive`: return `nothing` at once if there is no `input`. This also
  happens when standard input is not a terminal.

# What this does not do
- `CAP_EXEC` removes every other limit: the program it starts can do anything
  the current user can. It cannot be combined with `root`.
- This is a limit on commands, not an operating system sandbox. It does not
  defend against another process changing links while a command runs, or against
  hard links that already point to a file outside `root`.
- `CAP_WRITE` without `root` can create files that other programs later run.
- `CAP_NETWORK_OUT` can reach services on this machine and the local network.
"""
function start_valence_shell(; capabilities::Vector{Capability}=[CAP_READ, CAP_NETWORK_OUT],
                               root::AbstractString="/",
                               prompt::String="valence> ",
                               timeout_seconds::Int=300,
                               input::Union{AbstractString,Nothing}=nothing,
                               noninteractive::Bool=false)
    session = _session(capabilities, root, timeout_seconds)
    input === nothing || return _execute(session, input)
    # Without a terminal, reading standard input could block for ever.
    (noninteractive || !_stdin_is_interactive()) && return nothing
    _interact(session, prompt, timeout_seconds)
    return nothing
end

function _interact(s::Session, prompt, timeout_seconds)
    caps = join(string.(s.capabilities), ", ")
    println("Valence shell. Capabilities: [$caps]. Root: $(s.root). Time limit: $(timeout_seconds)s.")
    println("Type 'help' for commands, 'exit' to quit.")
    while true
        if time() >= s.deadline
            println("\nSession timed out after $(timeout_seconds)s.")
            return
        end
        print(prompt)
        flush(stdout)
        line = try
            readline(stdin; keep=true)
        catch e
            e isa InterruptException || rethrow()
            println("\nInterrupted.")
            return
        end
        isempty(line) && return println("\nEnd of input.")
        command = strip(line)
        if command in ("exit", "quit")
            return
        elseif command == "help"
            _valence_help(s)
        else
            try
                print(_execute(s, command))
            catch e
                println(e isa ErrorException ? e.msg :
                        e isa InterruptException ? "\nInterrupted." : sprint(showerror, e))
            end
        end
    end
end

function _valence_help(s::Session)
    if CAP_EXEC in s.capabilities
        println("CAP_EXEC is granted: any program can be run.")
    else
        for table in (BUILTINS, NETWORK_COMMANDS), capability in s.capabilities
            names = sort!([n for (n, (c, _)) in table if c == capability])
            isempty(names) || println("  $capability: ", join(names, ", "))
        end
    end
    println("  help, exit, quit")
end

"""Whether standard input is a terminal in an interactive Julia session."""
_stdin_is_interactive() = isinteractive() && stdin isa Base.TTY
