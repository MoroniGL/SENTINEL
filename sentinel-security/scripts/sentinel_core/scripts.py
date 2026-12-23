"""Code that arrives as data, is hidden, or was written a moment ago."""
from __future__ import annotations

import fnmatch
import itertools
import json
import os
import re

from . import containers
from .common import Pattern, clean, is_within
from .outline import plain_name
from .programs import CODE_OPTIONS, INTERPRETERS, LANGUAGES, PRELOADS, RUNS_SCRIPT, SHELLS, TOOL_HOME, VI, escapes, held, holds_command
from .databases import DATABASES, files_in
from .origins import FETCHERS, OR, Origins, as_it_is
from .sed import actions
from .shell import (HOLE, ITS_INPUT, MAX_CHOICES, NOWHERE, OUTPUT, STDIN, Arg, Reader, Unreadable, as_cat, editor_commands, editor_starts, first_words,
                    option_value, option_values, positional, printed, shell_options, told)
from .tasks import MAKEFILES, TASK_FILES, Makefile, package_scripts

DECODERS = {"base64", "base32", "basenc", "xxd", "uudecode", "openssl", "gpg", "gpg2"}
# What of openssl and gpg gives nothing that somebody hid: a random number, a digest, the dates of a certificate, a list of keys, or what it encrypts.
OPENSSL_SHOWS = Pattern(r"rand|dgst|md\d|sha\d[\w-]*|shake\d+|blake2\w+|rmd160|ripemd\d*|sm3|x509|req|rsa|dsa|ec|ecparam|dhparam|dsaparam|pkey|pkeyparam|genrsa|gendsa"
                        r"|genpkey|crl|verify|version|ciphers|speed|prime|passwd|help|list|info|errstr|ocsp|pkcs8|pkcs12|ca|kdf|mac|s_client|s_time")
GPG_SHOWS = Pattern(r"-[a-zA-Z]*[kKsbec][a-zA-Z]*|--(?:list|fingerprint|check|export|import|gen|full-gen|quick|sign|clear|detach|encrypt|symmetric|verify|recv|receive"
                    r"|search|refresh|send|version|edit|delete|card|locate|enarmor|lsign|show-keys)[\w-]*")
# `eval "$(X …)"` with one of these sets up a shell, by design.
SHELL_SETUP = {"ssh-agent", "direnv", "pyenv", "rbenv", "nodenv", "goenv", "jenv", "fnm", "mise", "asdf", "brew", "conda",
               "starship", "opam", "luarocks", "minikube", "dircolors", "keychain", "zoxide", "register-python-argcomplete", "getopt"}
SETUP_WORD = Pattern(r"-{0,2}(?:generate-)?(?:shell-?)?(?:completions?|env|init|hook|alias)(?:=\w+)?|--(?:zsh|bash|fish)")
# These print what is in a file or on another machine, whatever their words are.
PRINTS = set("cat head tail tac sed awk gawk grep egrep fgrep rg sort uniq cut tr jq yq git find xargs tee echo printf ssh psql redis-cli".split())
# What `node server` and `python3 -m tools.a` make of a name.
IMPLIED = (".py", "/__main__.py", "/__init__.py", ".js", "/index.js", ".mjs", ".ts", "/index.ts")
FURTHER = Pattern(r"/(?:dev|proc/self)/fd/[1-9]\d*")        # what 3< FILE gives a program
SHEBANG = Pattern(r"#!.*\b(python|node|perl|ruby|php|bun|deno|tsx|uv|awk|sed|expect|tclsh|Rscript|osascript|lua)")
# sqlite's .read x, psql's \i x, mysql's source x: the rest is in another file.
GOES_ON = Pattern(r"(?m)(?:^|[;|])[^\S\n]{0,99}:?(?:\.read|\\ir?|\\\.|source|so|load|(?:lua|py|py3|ruby)f(?:ile)?|@include)\s+[\"']?([^\s\"';]+)")
M4_QUOTES = Pattern(r"`([^`']{0,2000})'")
MAX_FILE = 200_000
MAX_READ = 600_000               # characters of all code that a command starts, and a thousand for each piece of it
# They do what a file, an option or their input says; a download there is code that nobody has read…
OBEYS = {"crontab": "", "at": "f", "batch": "", "make": "f", "gmake": "f", "just": "f", "ninja": "f", "awk": "f", "gawk": "f", "mawk": "f",
         "sed": "f", **dict.fromkeys(VI, "Ssu"), "nvim": "Ssul", "emacs": "lq", "gdb": "x", "lldb": "s", "expect": "f", "tclsh": "", "wish": "", "R": "f",
         "Rscript": "", "irb": "", "ghci": "", "ed": "", "red": "", **dict.fromkeys(LANGUAGES, "")}
INPUT_IS_CODE = {"at", "batch", "crontab", "gdb", "lldb", "ex", "ed", "red"}          # whatever else they are given
# Programs that can start others from a language of their own: the options that name a file with it, and how many plain words may name one.
OWN_SCRIPTS = {**{language: ("l" if language == "guile" else "", words) for language, words in LANGUAGES.items()},
               "awk": ("fE", 0), "gawk": ("fE", 0), "mawk": ("f", 0), "sed": ("f", 0), **dict.fromkeys(VI, ("Ssu", 0)),
               "nvim": ("Ssul", 0), "ed": ("", 0), "red": ("", 0), "emacs": ("l", 0), "gdb": ("x", 0), "lldb": ("s", 0), "expect": ("f", 1),
               "tclsh": ("", 1), "wish": ("", 1), "psql": ("f", 0), "mysql": ("", 0), "mariadb": ("", 0), "sqlite3": ("", 0), "dc": ("f", 9), "lftp": ("f", 0), "ftp": ("", 0), "sftp": ("b", 0)}
# Of those, some take their input for more of the same, whatever else they are given, and for some it is only ever data.
COMMANDED = VI | {"gdb", "lldb", "dc", "lftp", "ftp", "sftp"} | DATABASES
ONLY_DATA = {"awk", "gawk", "mawk", "sed", "emacs"}
# `go build`, `swift test`, a class, a package and what `-o` names are no files to read. A word like one of these is.
SOURCE = Pattern(r".*\.(?:go|java|jar|swift|kts?|jl|raku(?:mod)?|p6|scm|rkt|lua|rb|ml|l?hs|erl|escript|clj[cs]?|bb|c|cr|nims?|mac|sage|jsh|lisp|cl"
                 r"|sc|scala|dart|zig|v|vsh|tcl|janet|fnl|hy|[mc]?js|ts|coffee|ls|rs|csx?|fsx|exs?|m4)")
COMPILERS = {"go": "run|test|generate", "nim": "c|cc|cpp|r|e|js|compile", "crystal": "run|eval", "ghc": "(?!)", "dart": "run|test", "zig": "run|test",
             "v": "run|crun|watch|test", "scala-cli": "run|test", "jbang": "run", "stack": "script|runghc|runhaskell", "dotnet": "fsi|script|run",
             "kotlinc": "(?!)", "csi": "(?!)"}          # …and the subcommands that run it
MIXED = {"swift", "clojure", "clj", "bb", "sbcl", "maxima", "erl", "jsc", "m4", "coffee", "lsc", "d8", "janet"}             # the first word is a file or something else; for the rest it is a file
GO_VALUES = set("""C asmflags buildmode compiler covermode coverpkg exec gccgoflags gcflags installsuffix ldflags mod modfile o overlay p pgo pkgdir tags
toolexec""".split())
JAVA_PATHS = {"cp", "classpath", "class-path", "p", "module-path", "upgrade-module-path"}
JAVA_VALUES = JAVA_PATHS | set("""add-modules add-exports add-opens add-reads limit-modules patch-module enable-native-access source m module d
describe-module""".split())
# …and these change a service or a database with it.
APPLIES = {"kubectl", "oc", "psql", "mysql", "mariadb", "sqlite3", "mongosh", "docker", "podman", "terraform", "ansible-playbook", "redis-cli"}
# Programs that install or run what is behind an address, after one of these subcommands ("" for any).
FROM_URL = {name: set(verbs.split(",")) if verbs else set() for name, _, verbs in (line.partition(" ") for line in """
kubectl apply,create,replace
oc apply,create,replace,new-app
helm install,upgrade,template,pull,repo
terraform init,get
tofu init,get
docker build,compose,load,import,stack
podman build,load,import,play,kube
ansible-pull
ansible-galaxy
code
cursor
codium
brew tap,install,reinstall
rpm
dnf
yum
zypper
pacman
apt
apt-get
apk
dpkg
add-apt-repository
flatpak
snap
nix
nix-env
nix-shell
nix-build
cargo install
gem install,sources
asdf plugin,plugin-add
gh extension
""".strip().splitlines())}
# An option of an interpreter that may have its value in the next word, for all that is known here: then the script comes after that.
MAY_TAKE = Pattern(r"--(?!no-|trace-|inspect|watch|test|enable-|expose|preserve-|experimental-|allow-|unstable|hot|quiet|verbose)[\w-]+")
# Options of make and npm that take a value.
TASK_VALUES = {"directory", "file", "makefile", "include-dir", "eval", "prefix", "cwd", "dir", "filter", "workspace", "concurrency", "scope"}
WORKSPACES = Pattern(r"turbo|lerna|workspaces?|-[wCFr]|--(?:prefix|cwd|dir|filter|recursive|workspaces?)(?:=.*)?")


class Scripts(Origins):
    """Part of Rules: what interpreters, downloads and freshly written files would run."""

    nested, understood = 0, frozenset()        # how much was read inside the command, and what of it is done
    file = None                                # the script that is read next, when a program starts it by its name

    def too_much(self, text, depth):
        """Scripts start scripts. Reading goes on up to this much; a person has to look at what comes after it."""
        self.nested += len(text) + 1000
        if depth <= 8 and self.nested <= MAX_READ:
            return False
        self.stops_reading("This starts more code than SENTINEL reads")
        return True

    def stops_reading(self, why):
        """Asked even where only denials count: nobody knows what comes after."""
        before, self.only_denials = self.only_denials, False
        self.ask_command("unreadable", why, "Look at it, or run it in smaller parts.")
        self.only_denials = before

    def runs_code(self, run, prog, files, depth, reader):
        """What an interpreter is told to run: in its options, in a file, on its input, or printed by another program."""
        def judge(text):
            self.language(text, language, depth, args, run)
        args = run.args
        if "PATH" in run.env or "PATH" in reader.env:          # PATH=$PWD/bin:$PATH npm test
            language, by_name = None, [p for p in sorted(self.of_this_session(files)) if os.path.basename(p) == run.path]
            for path in by_name if not run.remote else ():
                self.written_code(path, files, judge, True)
        if prog in CODE_OPTIONS:                               # rake -e CODE
            for text in [t for a in option_values(args, *CODE_OPTIONS[prog][1:]) for t in a.texts]:
                self.language(text, CODE_OPTIONS[prog][0], depth)
        if prog in OWN_SCRIPTS:
            self.own_language(run, prog, files, depth, reader)
        if prog not in INTERPRETERS and prog != "eval":
            if "/" in run.path and not run.dynamic:            # ./x.sh or /tmp/x
                language = None
                self.script(Arg(run.path), judge, run, files, reader, True)
            return
        shell = prog in SHELLS or prog in ("source", ".", "eval")
        language, (kind, given) = "sh" if shell else prog, ("code", run.args) if prog == "eval" else told(prog, run.args)
        own = run.args[:len(run.args) - len(given)] if kind == "file" else run.args
        args = given[1:] if kind == "file" and (given[1:] or prog in SHELLS) else None            # `source x.sh` leaves $1 as it was
        if kind == "input" and prog in SHELLS:                 # sh -s a b
            args = shell_options(run.args, prog)[1]
        names = [a for a in option_values(own, *PRELOADS.get(prog, ("", ""))) if shell or prog == "R" or a.text.startswith((".", "/"))]      # node -r ./x.js y.js
        hidden, sources, within = None, [], []                 # code nobody can read, the runs that print the code, and those that print a part
        perhaps = []                                           # code behind a word that may be the value of an option nobody knows here
        if kind == "file":
            names += given[:1]
            if not shell and own and MAY_TAKE.fullmatch(own[-1].text):
                names += [given[k + 1] for k in first_words(given[1:])]
                perhaps = [t for a in option_values(given[1:], *INTERPRETERS[prog][:2]) for t in a.texts]
        elif kind == "module":
            names += self.module(given, files, reader)
            if given and given[0].text in ("pdb", "IPython", "ipdb", "pudb"):         # python -m pdb -c CODE x.py
                perhaps = [t for a in option_values(given[1:], "c", "command") for t in a.texts] + [run.stdin or ""]
        elif kind == "input":
            names += [] if any(FURTHER.fullmatch(a.text) for a in run.reads) else run.reads
            within = run.subs if HOLE in (run.stdin or "") else []
            sources = run.subs if (run.stdin or "").strip() == HOLE else [] if run.reads or run.stdin is not None else run.pipe_from
            if not sources and nothing_else(Arg(run.stdin or "")) and not (shell and run.stdin.strip() != HOLE):           # coproc sh, python3 <<< "$x"
                hidden = Arg(run.stdin, True)
        else:
            hidden = next((a for a in given if a.dynamic), None)
            within = run.subs if hidden is not None else []
        if any(FURTHER.fullmatch(a.text) for a in run.args + run.reads):                              # sh /dev/fd/3 3< x
            names += reader.numbered
            for text in dict.fromkeys(reader.given_texts):
                judge(text)
            if kind == "input" and not (reader.numbered or reader.given_texts):
                self.ask_command("unreadable", "Which script this runs is only known when it runs", "Write its path out.")
        if any(a.text == OUTPUT for a in names):               # sh <(…)
            sources = run.subs
        elif hidden is not None and nothing_else(hidden):      # sh -c "$(…)", xargs sh -c
            sources = run.subs + run.made + ([as_cat(run.via)] if run.via and run.via.prog in ("xargs", "parallel") else [])
        if self.unread([x for r in sources + within for x in [r] + r.feeds()], "runs it") or shell and sets_up_shell(run):
            return
        if sources:
            self.piped_code(sources, judge, files, reader)
        elif hidden is not None and (shell or nothing_else(hidden)):
            self.ask_command("unreadable", "The code this runs is only known when it runs", "Write the command out in full.")
        for a in names:
            if "://" in a.text:
                self.to_urls([a], "exec")
            elif a.text != OUTPUT:
                self.script(a, judge, run, files, reader, kind == "file" and a is given[0])
        if not shell:
            fed = self.unseen(run.feeds()) is not None
            for text in [t for a in given for t in a.texts] if kind == "code" else [run.stdin] if kind == "input" and run.stdin else perhaps:
                self.code(text, depth, prog, fed)

    def own_language(self, run, prog, files, depth, reader):
        """awk -f x.awk, psql < x.sql: what a program of this session's making tells one that has a language of its own."""
        def judge(text):
            self.language(text, prog, depth, None, run)
            for name in GOES_ON.findall(text)[:20]:
                self.script(Arg(name), judge, run, files, reader, asks=asks)
            if prog in DATABASES:
                self.taken_along([Arg(name) for name in files_in(text)], run, reader)
        if prog in VI:
            self.editor_files(editor_commands(run.args), reader.cwds)
        letters, words = OWN_SCRIPTS[prog]
        asks = "" if prog in DATABASES else "all"               # what is known of an SQL file is judged, and nobody is asked about the rest
        named = [(a, asks) for a in option_values(run.args, letters, "file script source eval load init-file batch" + " exec" * (prog in ("awk", "gawk")))]
        if prog in LANGUAGES:
            named += self.programs_named(run, prog, letters, files, reader)
        else:
            named += [(a, asks) for a in positional(run.args, letters)[:words]]
        told_here = "\n".join(t for a in run.args for word in a.texts for t in held(word))
        by_input = prog in COMMANDED or any(STDIN.fullmatch(a.text) for a, _ in named) or not named and prog not in ONLY_DATA
        for a, about in named + [(a, asks) for a in (run.reads if by_input else []) + [Arg(name) for name in GOES_ON.findall(told_here)[:20]]]:
            if not STDIN.fullmatch(a.text):
                self.script(a, judge, run, files, reader, asks=about)
        if by_input:
            for text in [run.stdin] if run.stdin else [t for r in run.pipe_from for t in printed(r) or ()]:
                judge(text)

    def programs_named(self, run, prog, letters, files, reader):
        """[(word, what may be asked about it)]: the words of a language's program that name what it runs. A subcommand, a class or a package is
        read when this session made a file of that very name, and nobody is asked about it otherwise."""
        if prog in ("java", "kotlin"):
            return self.java_words(run, files, reader)
        found, words = [], positional(run.args, letters + "o" * (prog in COMPILERS), GO_VALUES if prog == "go" else ())
        if prog == "go":                                     # its long options have one dash
            words = [a for b, a in zip([Arg("")] + run.args, run.args) if a.text[:1] != "-" and not (b.text[:1] == "-" and b.text.lstrip("-") in GO_VALUES)]
        verb = words[0].text if words else ""
        for k, w in enumerate(words if prog in COMPILERS else words[:1]):
            runs = k == 0 or re.fullmatch(COMPILERS.get(prog, ""), verb)
            whole = k < 2 and verb not in ("test", "generate") and nothing_else(w)
            sure = runs and (SOURCE.fullmatch(w.text) or whole) or prog not in COMPILERS and prog not in MIXED
            found.append((w, "all" if sure else "known"))
            if prog == "go" and k == 1 and verb == "run" and not sure:            # go run ./cmd/x: the files in that folder
                folders = self.places_of([w], reader)
                found += [(Arg(p), "all") for p in sorted(self.of_this_session(files)) if p.endswith(".go") and os.path.dirname(p) in folders]
        return found

    def java_words(self, run, files, reader):
        """What java runs: a jar, a source file, or a class from the places that -cp names. A jar whose name is only known when it runs is the
        project's own, unless this session made, fetched or unpacked one."""
        args, plain, jar, k = run.args, None, any(a.text == "-jar" for a in run.args), 0
        fresh = self.unpacks or self.cloned or any(r.name in FETCHERS for r in (self.reader or reader).runs) or any(
            p.endswith(".jar") for p in self.of_this_session(files))
        found, by_path = [], False
        while k < len(args) and plain is None:
            a, k = args[k], k + 1
            name, eq, value = a.text.lstrip("-").partition("=")
            if a.text[:1] == "@":
                found.append((Arg(a.text[1:], a.dynamic), "known"))
            elif a.text[:1] != "-":
                more = [b.text for b in args[k:]]
                plain = None if nothing_else(a) and any(t[:1] == "-" and t.lstrip("-") in JAVA_PATHS | {"jar"} for t in more) else a          # $JAVA_OPTS -jar x
            elif name in JAVA_VALUES:
                given = Arg([t.partition("=")[2] for t in a.texts], a.dynamic, a.glob) if eq else args[k] if k < len(args) else Arg("")
                k += not eq
                by_path = by_path or name in JAVA_PATHS | {"m", "module"}
                parts = [p for t in given.texts for p in re.split("[:;]", t)] if name in JAVA_PATHS else []
                found += [(Arg(p, given.dynamic, "*" in p), "all" if p.endswith(".jar") else "known") for p in parts if p]
                if given.dynamic and name in JAVA_PATHS and fresh:
                    found.append((given, "all"))
            elif re.match(r"-(?:javaagent|agentpath|Xbootclasspath/[ap]):", a.text):
                found.append((Arg(a.text.partition(":")[2].partition("=")[0], a.dynamic), "known"))
        if plain is not None:
            sure = plain.text.endswith((".jar", ".java", ".kts", ".kt")) or any(a.text[:8] == "--source" for a in args) or nothing_else(plain)
            found.append((plain, "known" if jar and plain.dynamic and not fresh or not sure or by_path and nothing_else(plain) else "all"))
        return found

    def own_text(self, text, prog, depth, run=None):
        """What a program for one of these does besides its own work: it starts others, writes files, deletes data."""
        file, self.file = self.file, None                       # that is the name of this text, and not of the commands in it
        starts = actions(text) if prog == "sed" else [("e", c) for c in escapes(text)] if prog not in LANGUAGES else []
        for letter, command in starts + [("e", c) for c in editor_starts(run.args if run else [], text) if prog in VI and ("e", c) not in starts]:
            if letter in "es" and command:
                self.shell(command, depth + 1)
            if letter == "s":
                self.ask_command("unreadable", "The code this runs is only known when it runs", "Write the command out in full.")
        self.file = file
        if prog in VI:
            self.editor_files(text, self.at)
        if prog == "sed":
            self.sed_files(text, self.at)
        elif prog in DATABASES:
            self.changes_data([text], prog, run)
        elif prog == "m4":                                      # syscmd(`rm x')
            self.code(M4_QUOTES.sub(lambda m: json.dumps(m.group(1)), text), depth, prog)
        else:
            self.code(text, depth, "awk" if prog.endswith("awk") else prog)

    def module(self, given, files, reader):
        """The files of this session that `python -m NAME` runs."""
        known, words = self.of_this_session(files), given[:1]
        if given and given[0].text in RUNS_SCRIPT:             # python -m pdb x.py, python -m trace --count -m tools.a
            words = given[1:]
        paths = self.places_of(words + [Arg(a.text.replace(".", "/")) for a in words], reader)
        return [Arg(p + end) for p in paths for end in ("", *IMPLIED) if p + end in known]

    def of_this_session(self, files):
        return {p for p in {*self.drafts, *self.copies, *files, *self.wrote} if p[:1] == "/"}

    def script(self, arg, judge, run, files, reader, by_name=False, asks="all"):
        """A file that is run; `judge` gets its text. Where a part of its name is only known when it runs, the files of this session
        that fit the rest are read. `asks`: about "all" that nobody can know, only about files "known" to this session, or about nothing."""
        if asks == "all" and (arg.dynamic and not TOOL_HOME.fullmatch(arg.text) and (nothing_else(arg) or not run.subs) or re.match(r"/dev/fd/\d", arg.text)):
            self.ask_command("unreadable", "Which script this runs is only known when it runs", "Write its path out.")
        if run.remote == "container":              # the folder of a script may be one of this machine
            arg = containers.Shared(run.outer, self.ctx.home).here(arg.text, run.folder) or arg
        known, paths = self.of_this_session(files), self.places_of([arg], run if run.cwds and not run.remote else reader)
        paths += [p + end for p in paths for end in IMPLIED if p + end in known]
        for text in arg.texts:
            rest = re.split("[$%s]" % HOLE, text)[-1]
            if rest != text and "/" in rest:
                paths += [p for p in known if p.endswith(rest[rest.index("/"):])]
            elif arg.glob:
                paths += [p for p in known if any(fnmatch.fnmatchcase(p, self.absolute(text, cwd or NOWHERE)) for cwd in reader.cwds)]
        for path in dict.fromkeys(paths):
            self.written_code(path, files, judge, by_name and not run.remote, asks)

    def unseen(self, upstream):
        """The first download or decoder among these runs: nobody has seen what comes out of it."""
        return next((r for r in upstream if r.name in FETCHERS or decodes(r) or r.prog == "openssl" and "s_client" in r.words()), None)

    def unread(self, upstream, does):
        """Code that a download or a decoder produces. True when it was found, and denied."""
        r = self.unseen(upstream)
        if r is None:
            return False
        if r.name in FETCHERS:
            self.add("deny", "remote-exec", "This downloads code and %s without anyone seeing it" % does,
                     fix="Download it to a file, read it, then ask to run it.")
        else:
            self.add("deny", "remote-exec", "This decodes hidden text and %s" % does, fix="Decode it to a file and read it first.")
        return True

    def fetches_code(self, run, prog):
        """Programs that take what they do from an address, a download or a decoder."""
        feeds = run.feeds()
        if feeds and prog in OBEYS:
            named = list(option_values(run.args, OBEYS[prog], "file script source eval load")) if OBEYS[prog] else []
            if prog in INPUT_IS_CODE or any(v.dynamic or v.text in ("-", "/dev/stdin") for v in named) \
                    or prog == "expect" and any(w.text == "-" for w in run.args) or not OBEYS[prog] and not any(not w.dynamic and w.text != "-" for w in positional(run.args)):
                self.unread(feeds, "makes %s run it" % prog)
        elif feeds and prog in APPLIES and self.unseen(feeds) is not None and (
                run.subs or option_value(run.args, "ec", "execute command", "hUdpufnvoPD") is None):
            self.ask_command("downloaded-code", "This hands something to %s that was downloaded or decoded a moment ago, and nobody has read it"
                             % prog, "Save it to a file and read it first.")
        verbs = FROM_URL.get(prog)
        if verbs is not None:
            words = [w.text for w in positional(run.args)]
            if not verbs or verbs & set(words[:2]):
                for a in run.args:
                    m = re.match(r"(?:-{1,2}[\w-]+=)?((?:git\+)?[a-z][a-z0-9+.-]*://.*|github:[\w.-]+/[\w.-]+.*)", a.text, re.S)
                    if m:
                        self.to_urls([Arg(re.sub(r"^github:", "https://github.com/", m.group(1)).replace("git+", "", 1), a.dynamic)], "exec")

    def piped_code(self, runs, judge, files, reader):
        """Something | sh, or sh <(something): the code is what the last of these programs print."""
        inner = {id(x) for r in runs for x in r.feeds()}
        for last in [r for r in runs if id(r) not in inner]:
            texts, words = printed(last), positional(last.args)
            if texts is not None:
                for text in texts:
                    judge(text)
            elif last.name != "cat" or any(w.dynamic for w in words + last.reads):
                self.ask_command("unreadable", "The code this runs is only known when it runs (it comes from %s)"
                                 % plain_name(last.prog, 30), "Save it to a file and read it first.")
            else:
                pieces = []                                    # cat x - y prints one after the other
                for a in words or [Arg("-")]:
                    found, own = [], ITS_INPUT.fullmatch(a.text)
                    for file in last.reads if own else [a]:
                        self.script(file, found.append, last, files, reader)
                    if own and last.stdin is not None:
                        found.append(last.stdin)
                    elif own and not last.reads:
                        self.piped_code(last.pipe_from, found.append, files, reader)
                    pieces.append(found or [""])
                for parts in itertools.islice(itertools.product(*pieces), MAX_CHOICES):
                    if any(parts):
                        judge("".join(parts))

    def language(self, text, language, depth, args=None, run=None):
        """Judge a text as the program that would run it reads it. When it is started by itself, its first line names that program.
        `args`: the words that it is given. `run`: the program that starts it."""
        if language is None:
            first = SHEBANG.match(text)
            language = {"uv": "python"}.get(first.group(1), first.group(1)) if first else "sh"
        told_apart = sorted(run.env.items()) if run and language in SHELLS else run.words() if run and language in DATABASES else ""          # psql -h OTHER
        case = tuple(self.at), text, language, self.only_denials, repr((args, told_apart)), run and run.remote
        if case in self.understood:
            return
        self.understood |= {case}
        if language in SHELLS:
            self.shell(text, depth + 1, args, run, language)
        elif language in OWN_SCRIPTS:
            self.own_text(text, language, depth, run)
        else:
            self.code(text, depth + 1, language)

    def text_of(self, path, asks="all"):
        """What is in a file; None when it cannot be read."""
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read(MAX_FILE + 1)
        except OSError:
            return None
        if len(text) > MAX_FILE and asks:
            self.stops_reading("This runs %s, which is longer than SENTINEL reads" % clean(path, 90))
        return text[:MAX_FILE]

    def written_code(self, path, files, judge, by_name=False, asks="all"):
        """A file that this session wrote or downloaded is read before something runs what is in it; `judge` gets its text.
        `by_name`: it knows where it lies, by $0 or __file__. `asks`: see script."""
        origin = self.copies.get(path) or self.wrote.get(path) or ""
        if origin.startswith("net:"):
            self.ask_command("downloaded-code", "This runs a file downloaded in this session from %s" % clean(origin[4:], 60),
                             "Read it first and tell the user what it does.", as_it_is(path))
        if path in files:
            self.add("deny", "remote-exec", "This downloads code from %s and runs it in the same step" % clean(files[path], 60),
                     fix="Download it, read it, then ask to run it.")
        elif path in self.drafts or origin:
            text = self.drafts[path] if path in self.drafts else self.text_of(path, asks)
            if text is not None:
                for reading in text.split(OR):
                    self.file = path if by_name else None
                    judge(reading)
                    self.file = None
            elif path in self.drafts and path in self.made_from.get(path, ()):               # jq … package.json > x && mv x package.json
                known = self.text_of(path, asks) if origin else None
                if known is not None:
                    judge(known)
            elif path in self.drafts and asks:
                self.ask_command("unreadable", "This writes a script and runs it in the same step", "Write it first, then run it.")
        elif asks != "known":
            folder = next((v for k, v in list(self.cloned.items()) + list(self.wrote.items()) if v.startswith("net:") and is_within(path, k)), None)
            if folder and not self.ctx.wanted("link:" + folder[4:], "run:"):
                self.ask_command("downloaded-code", "This runs a file from %s, which was downloaded in this session" % clean(folder[4:], 80),
                                 "Read it first and tell the user what it does.", as_it_is(path))
            elif not folder and self.unpacks and (asks or files) and not os.path.lexists(path):
                self.ask_command("downloaded-code", "This downloads or unpacks something and runs a file from it in the same step",
                                 "Unpack it first, read the file, then ask to run it.")
        self.new_parts(path, judge)

    def new_parts(self, path, judge):
        """What this same command put into a file that was there already, when something runs the file. A part of a script is no script:
        only what is refused anywhere counts, but the scripts that `npm pkg set` writes are known in full."""
        for text in self.edits.get(path, ())[:20]:
            if os.path.basename(path) == "package.json" and re.match(r"\s*\{[\s\S]*\}\s*$", text):
                judge(text)
                continue
            before, self.only_denials = self.only_denials, True
            for part in dict.fromkeys([text] + re.split("[\"']", text)):
                if len(part.split()) > 1:
                    self.language(part, "sh", 1)
            if os.path.basename(path) not in TASK_NAMES:
                judge(text)
            self.only_denials = before

    def runs_task(self, run, prog, files, reader, depth):
        """make and npm run do what a file in the project says. What this session wrote or downloaded of it is read first."""
        known, words = self.of_this_session(files), [w.text for w in positional(
            [a for b, a in zip([Arg("")] + run.args, run.args) if not (re.fullmatch(r"-\w*[jl]", b.text) and re.fullmatch(r"[\d.]+", a.text))],      # make -j 8
            "CfIoWE", TASK_VALUES)]
        if TASK_FILES[prog] != MAKEFILES:
            words = [w.text for w in run.args if not w.text.startswith("-")]          # no script is named like the value of an option
            # Any of them may be meant: a script starts those of other packages. Nobody is asked about one that is not needed here.
            anywhere = any(WORKSPACES.fullmatch(text) for text in [prog] + run.words())
            for path in sorted(p for p in known if os.path.basename(p) in TASK_FILES[prog]):
                folder = os.path.dirname(path)
                if anywhere or self.drafts.get(path, "") is not None or any(is_within(cwd or NOWHERE, folder) for cwd in reader.cwds):
                    self.written_code(path, files, lambda text: self.tasks(package_scripts, (text, words), folder, depth))
            for path in [p for p in self.edits if os.path.basename(p) in TASK_FILES[prog] and p not in known]:
                self.new_parts(path, lambda text: self.tasks(package_scripts, (text, words), os.path.dirname(path), depth))
            return
        given = {name: value.text for name, value in run.env.items()}
        for name, value in [w.split("=", 1) for w in words if "=" in w]:             # make SHELL='…', make CC='…'
            given[name.rstrip(":+?")] = value
            if holds_command(value):
                self.shell(value, depth + 1)
        goals, folder = [w for w in words if "=" not in w], Arg(os.path.join(".", *(v.text for v in option_values(run.args, "C", "directory"))))
        names = [v.text for v in option_values(run.args, "f", "file makefile")] or list(MAKEFILES)
        for base in [self.absolute(folder.text, cwd or NOWHERE) for cwd in reader.cwds]:
            def load(name):
                path, found = self.absolute(name, base), []
                if path in known:
                    self.written_code(path, files, found.append)
                return "\n".join(found)

            def judge(text):
                self.tasks(lambda: Makefile(text, given, load).commands(goals), (), base, depth)
            for name in names + given.get("MAKEFILES", "").split() + sorted(p for p in known if p.endswith(".mk")):
                if STDIN.fullmatch(name):
                    self.piped_code([as_cat(run)], judge, files, reader)
                elif self.absolute(name, base) in known:
                    self.written_code(self.absolute(name, base), files, judge)
                else:
                    self.new_parts(self.absolute(name, base), judge)

    def tasks(self, read, given, folder, depth):
        """Judge the command lines that `read` finds in a build file. They are full of variables, and nothing is asked about those;
        but which program they start has to be known."""
        try:
            lines = read(*given)
        except (Unreadable, RecursionError):
            self.stops_reading("SENTINEL could not read what a build file of this session runs")
            return
        for line in lines:
            if self.nested > MAX_READ:            # and somebody was asked about that
                break
            before, at = self.only_denials, self.at
            if not before and (HOLE in line or "$" in line):
                if starts_unknown(line):
                    self.ask_command("unreadable", "A build file of this session starts a program that is only known when it runs",
                                     "Write its name out there.")
                self.only_denials = True
            self.at = [folder]
            self.language(line, "sh", depth)
            self.at = at
            self.only_denials = before


TASK_NAMES = {name for names in TASK_FILES.values() for name in names}


def sets_up_shell(run):
    """`eval "$(ssh-agent -s)"`, `source <(kubectl completion bash)`: what a program on this machine prints to be run."""
    makers = run.subs + run.made
    return bool(makers) and all(r.prog in SHELL_SETUP or r.prog not in PRINTS and r.name not in INTERPRETERS and "/" not in r.path
                                and any(SETUP_WORD.fullmatch(w) for w in r.words()[:3]) for r in makers)


def starts_unknown(command):
    """Is it only known when it runs which program this starts, or which code?"""
    try:
        runs = Reader("/", "/").read(command)
    except (Unreadable, RecursionError):
        return True
    return any(r.dynamic and not r.remote and (r.prog not in SHELLS and r.prog != "eval" or any(nothing_else(a) for a in r.args)) for r in runs)


def nothing_else(arg):
    """Is this text nothing but the result of something computed?"""
    return any(re.fullmatch(r"[\s\"';]*(?:%s|\$(?:\w+|\?)%s?)[\s\"';]*" % (HOLE, HOLE), t) for t in arg.texts)


def decodes(run):
    """Does this give something that nobody could read before: decoded, decrypted, or taken out of a signed message?"""
    prog, words = run.prog, run.words()
    if prog not in DECODERS:
        return False
    if prog in ("base64", "base32", "basenc"):
        return any(re.fullmatch(r"-[a-zA-Z]*[dD][a-zA-Z]*|--d\w*", t) for t in words)
    if prog == "xxd":
        return any(re.match("--?r", t) for t in words) or any(a.dynamic for a in run.args)
    if prog.startswith("gpg"):
        return any(re.match(r"-[a-zA-Z]*d|--de(?:cr|arm)", t) for t in words) or not any(GPG_SHOWS.fullmatch(t) for t in words)
    if prog == "openssl":
        verb, given = next((t for t in words if not t.startswith("-")), ""), {t.replace("--", "-", 1) for t in words}
        if re.fullmatch(r"enc|base64|zlib|(?:aes|des|chacha|camellia|aria|sm4|bf|blowfish|rc[245]|cast\d?|seed|idea)[\w-]*", verb):          # encrypting twice in these is decrypting
            return "-d" in given or any(re.search("(?i)ctr|ofb|chacha|rc4|none|null", t) for t in given)
        return not OPENSSL_SHOWS.fullmatch(verb) and not (given & {"-encrypt", "-sign", "-derive"} and not any(re.match("-(?:decrypt|verify)", t) for t in given))
    return True
