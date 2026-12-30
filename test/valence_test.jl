# SPDX-License-Identifier: MPL-2.0
# Security tests for the Valence shell. Most of them set up a directory the
# shell may use, a secret outside it, and then try to get out.

using Test
using ShellIntegration
using ShellIntegration: _parse_line, _curl, _ping, _dig, _nslookup, _nc

const SECRET = "canary-7f3a91"

"""Run `f(root, outside)` with a small tree to use and a secret beside it."""
function with_tree(f)
    mktempdir() do base
        base = realpath(base)
        root = mkpath(joinpath(base, "root"))
        outside = mkpath(joinpath(base, "root-outside"))  # shares a name prefix
        write(joinpath(outside, "secret"), SECRET)
        write(joinpath(root, "a.txt"), "one\ntwo\nthree\n")
        write(joinpath(root, ".hidden"), "h\n")
        mkpath(joinpath(root, "sub", "deep"))
        write(joinpath(root, "sub", "b.jl"), "two = 2\n")
        symlink(joinpath(outside, "secret"), joinpath(root, "link"))
        symlink(outside, joinpath(root, "linkdir"))
        symlink(joinpath(outside, "new"), joinpath(root, "broken"))
        f(root, outside)
    end
end

"""Every path below `dir` with its contents, to detect any change."""
snapshot(dir) = Dict(joinpath(r, f) => read(joinpath(r, f), String)
                     for (r, _, fs) in walkdir(dir) for f in fs if isfile(joinpath(r, f)))

run_line(line, caps...; kw...) = start_valence_shell(; capabilities=Capability[caps...], input=line, kw...)

@testset "Valence shell" begin

    @testset "parser follows POSIX quoting" begin
        @test _parse_line("  a  bc\td ") == ["a", "bc", "d"]
        @test _parse_line("'a b' \"c d\" e\\ f") == ["a b", "c d", "e f"]
        @test _parse_line("a'b'\"c\"d") == ["abcd"]
        @test _parse_line("'' \"\"") == ["", ""]
        @test _parse_line("'\$x;`y`'") == ["\$x;`y`"]
        @test _parse_line("\"\\\$ \\\\ \\n\"") == ["\$ \\ \\n"]
        @test isempty(_parse_line("   "))
    end

    @testset "parser refuses: $(repr(line))" for line in [
        "a; b", "a | b", "a && b", "a & b", "a > b", "a < b", "a \$(b)", "a `b`", "a \$b",
        "a \"\$(b)\"", "a \"`b`\"", "a *", "a ?", "a [b]", "a {b,c}", "a ~", "a # b", "! a",
        "(a)", "a\nb", "a\rb", "a\0b", "'a\nb'", "'a", "\"a", "a\\", "\xff"]
        @test_throws ErrorException _parse_line(line)
    end

    if Sys.isunix()
        @testset "parser agrees with sh on every short line" begin
            # Every line of up to five of these characters that the parser
            # accepts must give sh the same words.
            alphabet = ['a', ' ', '\'', '"', '\\', '$', ';', '`']
            script, expected, accepted = IOBuffer(), IOBuffer(), 0
            for n in 1:5, cs in Iterators.product(ntuple(_ -> alphabet, n)...)
                line = join(cs)
                words = try
                    _parse_line(line)
                catch e
                    e isa ErrorException || rethrow()
                    continue
                end
                accepted += 1
                println(script, "printf '[%s]' x ", line, "; echo")
                println(expected, "[x]", join("[$w]" for w in words))
            end
            @test accepted > 1000
            mktemp() do path, io
                write(io, take!(script))
                close(io)
                @test read(`sh $path`, String) == String(take!(expected))
            end
        end
    end

    @testset "each command needs its capability" begin
        everything = (CAP_READ, CAP_WRITE, CAP_NETWORK_OUT, CAP_NETWORK_IN, CAP_ENV)
        for table in (ShellIntegration.BUILTINS, ShellIntegration.NETWORK_COMMANDS),
            (name, (needed, _)) in table
            others = filter(!=(needed), everything)
            err = try run_line("$name x", others...) catch e e end
            @test err isa ErrorException && occursin("needs $needed", err.msg)
        end
        for name in ["sh", "touch2", "/bin/cat", "./cat", "python3", "ssh", "wget", "CAT", ""]
            @test_throws ErrorException run_line("'$name' x", everything...)
        end
    end

    @testset "read commands" begin
        with_tree() do root, _
            r(line) = run_line(line, CAP_READ; root)
            @test r("cat a.txt sub/b.jl") == "one\ntwo\nthree\ntwo = 2\n"
            @test r("cat $root/a.txt") == "one\ntwo\nthree\n"
            @test r("ls") == "a.txt\nbroken\nlink\nlinkdir\nsub\n"
            @test startswith(r("ls -a"), ".hidden\n")
            @test r("head -n 1 a.txt") == "one\n"
            @test r("tail -n 2 a.txt") == "two\nthree\n"
            @test r("wc a.txt") == "3 3 14 a.txt\n"
            @test r("grep -n t a.txt") == "2:two\n3:three\n"
            @test r("grep -r two .") == "./a.txt:two\n./sub/b.jl:two = 2\n"
            @test r("grep -i ONE a.txt") == "one\n"
            @test r("grep -F 't.o' a.txt") == ""
            @test r("grep -F -i 'TWO' a.txt") == "two\n"
            for name in ["a+b(c).x", "é[1]^\$\\E.x"]
                write(joinpath(root, name), name * "\n")
                @test r("find . -name '$name'") == "./$name\n"
                @test r("grep -F '$name' '$name'") == "$name\n"
                rm(joinpath(root, name))
            end
            @test r("find -name '*.jl'") == "./sub/b.jl\n"
            @test r("find sub") == "sub\nsub/b.jl\nsub/deep\n"
            for bad in ["cat", "cat sub", "cat -n a.txt", "head -n x a.txt", "grep '(' a.txt", "ls -l"]
                @test_throws ErrorException r(bad)
            end
        end
    end

    @testset "write commands" begin
        with_tree() do root, _
            w(line) = run_line(line, CAP_WRITE; root)
            w("touch new"); @test isfile(joinpath(root, "new"))
            w("mkdir d"); @test isdir(joinpath(root, "d"))
            w("mkdir -p x/y/z"); @test isdir(joinpath(root, "x", "y", "z"))
            w("cp a.txt copy.txt"); @test read(joinpath(root, "copy.txt"), String) == "one\ntwo\nthree\n"
            w("cp a.txt d"); @test isfile(joinpath(root, "d", "a.txt"))
            w("mv copy.txt d/moved"); @test isfile(joinpath(root, "d", "moved")) && !ispath(joinpath(root, "copy.txt"))
            for bad in ["cp a.txt new", "mv a.txt new", "mkdir d", "mv x x/y/in", "mv . d/r", "touch ..", "mv link d"]
                @test_throws ErrorException w(bad)
            end
            @test read(joinpath(root, "a.txt"), String) == "one\ntwo\nthree\n"
        end
    end

    @testset "nothing outside the root can be read or changed" begin
        with_tree() do root, outside
            before = snapshot(outside)
            reads = ["cat link", "cat linkdir/secret", "cat ../root-outside/secret",
                     "cat $outside/secret", "cat sub/../../root-outside/secret", "head link",
                     "tail link", "wc link", "ls linkdir", "ls ..", "ls $outside", "grep c link",
                     "grep -r canary linkdir", "grep -r canary ..", "find ..", "find linkdir",
                     "cp link copied", "cat linkdir/../secret"]
            writes = ["touch linkdir/t", "touch ../t", "touch broken", "touch link", "mkdir linkdir/d",
                      "mkdir -p linkdir/d/e", "mkdir -p ../root-outside/d", "cp a.txt linkdir",
                      "cp a.txt linkdir/n", "cp a.txt broken", "cp a.txt ../root-outside/n",
                      "mv a.txt linkdir", "mv a.txt broken", "mv linkdir/secret here", "mkdir broken"]
            for line in [reads; writes]
                @test_throws ErrorException run_line(line, CAP_READ, CAP_WRITE; root)
            end
            @test !occursin(SECRET, run_line("grep -r canary .", CAP_READ; root))
            @test !occursin("secret", run_line("find", CAP_READ; root))
            @test snapshot(outside) == before

            # The message must not tell whether an outside path exists.
            message(path) = replace(try run_line("cat $path", CAP_READ; root) catch e e.msg end, path => "")
            @test message("$outside/secret") == message("$outside/absent")
        end
    end

    @testset "read permission cannot write, whatever the line" begin
        with_tree() do root, _
            before = snapshot(root)
            made = joinpath(root, "made")
            for line in ["ls .; touch made", "ls . && touch made", "ls | tee made", "cat a.txt > made",
                         "ls \$(touch made)", "ls `touch made`", "find . -exec touch made \\;",
                         "find . -delete", "find . -fprint made", "grep -f a.txt x", "touch made",
                         "ls\ntouch made", "ls & touch made", "cat <(touch made)", "tail -f a.txt"]
                @test_throws ErrorException run_line(line, CAP_READ; root)
                @test !ispath(made)
            end
            @test snapshot(root) == before
        end
    end

    @testset "random lines never escape" begin
        commands = ["cat", "ls", "ls -a", "head", "tail", "wc", "find", "grep -r canary", "grep canary",
                    "touch", "cp", "mv", "mkdir", "mkdir -p"]
        paths = [".", "a.txt", "sub", "sub/b.jl", "sub/deep", "..", "link", "linkdir", "linkdir/secret", "linkdir/new", "broken",
                 "sub/..", "sub/../..", "new", "new/x", "../root-outside/secret", "../root-outside/n"]
        noise = [";", "|", ">", "&&", "'", "\"", "\\", "--", "-exec", "-name", "\$(cat link)", "`cat link`"]
        ran = 0
        for _ in 1:20  # start afresh, as the lines move and create files
            with_tree() do root, outside
                before = snapshot(outside)
                for i in 1:300
                    # Half are well-formed commands on tempting paths, half are noise.
                    line = isodd(i) ? join([rand(commands); rand(paths, rand(1:2))], " ") :
                           join(rand([commands; paths; noise], rand(1:6)), rand([" ", " ", ""]))
                    out = try
                        run_line(line, CAP_READ, CAP_WRITE; root)
                    catch e
                        e isa Union{ErrorException,Base.IOError,ArgumentError} || rethrow()
                        continue
                    end
                    ran += 1
                    occursin(SECRET, out) && @test line == "leaked the secret"
                end
                @test snapshot(outside) == before
            end
        end
        @test ran > 200  # usually about 450; guards against testing nothing
    end

    @testset "environment needs CAP_ENV" begin
        withenv("VALENCE_TEST" => SECRET) do
            @test run_line("printenv VALENCE_TEST", CAP_ENV) == SECRET * "\n"
            @test occursin("VALENCE_TEST=$SECRET", run_line("env", CAP_ENV))
            @test_throws ErrorException run_line("env sh", CAP_ENV)
            if Sys.islinux()
                for path in ["/proc/self/environ", "/proc/$(getpid())/environ", "/dev/fd/0", "/sys/kernel"]
                    @test_throws ErrorException run_line("cat $path", CAP_READ)
                end
                @test_throws ErrorException run_line("grep -r $SECRET /proc", CAP_READ)
            end
        end
    end

    @testset "network commands build fixed arguments" begin
        @test _curl(["https://example.com/x"])[end-1:end] == ["--url", "https://example.com/x"]
        @test _curl(["-I", "http://h/"])[1:2] == ["curl", "-q"]
        for bad in [["file:///etc/passwd"], ["-o", "x", "http://h/"], ["-K", "x"], ["-d", "@/etc/passwd", "http://h/"],
                    ["--config", "x"], ["http://h/", "http://i/"], ["-T", "a.txt", "http://h/"], [], ["scp://h/x"]]
            @test_throws ErrorException _curl(String[bad...])
        end
        @test _dig(["example.com", "MX"]) == ["dig", "example.com", "MX"]
        @test _nslookup(["example.com", "::1"]) == ["nslookup", "example.com", "::1"]
        @test _ping(["-c", "2", "h"])[end-1:end] == ["2", "h"]
        @test _nc(["-l", "8080"]) == ["nc", "-l", "8080"]
        for (f, bad) in [(_dig, ["-f", "x"]), (_dig, ["+x"]), (_nslookup, ["-x"]), (_ping, ["-f", "h"]),
                         (_ping, ["-c", "99", "h"]), (_nc, ["h", "80"]), (_nc, ["-l", "80", "-e", "sh"]),
                         (_nc, ["-l", "99999"]), (_dig, ["a;b"])]
            @test_throws ErrorException f(String[bad...])
        end
    end

    if Sys.isunix()
        @testset "CAP_EXEC starts programs directly" begin
            @test run_line("printf '%s|' 'a b' c", CAP_EXEC) == "a b|c|"
            @test_throws ErrorException run_line("echo a; echo b", CAP_EXEC)
            @test_throws ErrorException run_line("rm -rf /nonexistent", CAP_EXEC)
            @test_throws ErrorException run_line("no-such-program-xyz", CAP_EXEC)
            @test_throws ErrorException run_line("false", CAP_EXEC)
            @test_throws ArgumentError run_line("ls", CAP_EXEC; root=tempdir())
        end

        @testset "a program is stopped at the time limit" begin
            for line in ["sleep 30", "sh -c 'sleep 30 & sleep 30'"]
                seconds = @elapsed @test_throws ErrorException run_line(line, CAP_EXEC; timeout_seconds=1)
                @test seconds < 10
            end
        end
    end

    @testset "interactive session" begin
        with_tree() do root, _
            session = ShellIntegration._session([CAP_READ], root, 60)
            output = mktemp() do inpath, inio
                write(inio, "help\n\nhead -n 1 a.txt\ntouch x\nexit\ncat a.txt\n")
                close(inio)
                mktemp() do _, outio
                    open(inpath) do input
                        redirect_stdio(stdin=input, stdout=outio) do
                            ShellIntegration._interact(session, "> ", 60)
                        end
                    end
                    seekstart(outio)
                    read(outio, String)
                end
            end
            @test occursin("CAP_READ: cat, find, grep", output)
            @test occursin("> one\n", output)
            @test occursin("'touch' needs CAP_WRITE", output)
            @test !occursin("three", output)
        end
    end
end
