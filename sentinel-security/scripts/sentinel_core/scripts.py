"""Code that arrives as data, is hidden, or was written a moment ago."""
from __future__ import annotations

import fnmatch
import itertools
import os
import re

from . import containers, detect
from .common import Pattern, clean, is_within
from .files import COPIES, NO_FILE, copied
from .outline import plain_name
from .programs import CODE_OPTIONS, CURL_LONG, INTERPRETERS, LANGUAGES, PRELOADS, RUNS_SCRIPT, SHELLS, TOOL_HOME, WGET_LONG, escapes, held, holds_command
from .sed import actions
from .shell import (HOLE, MAX_CHOICES, NOWHERE, OUTPUT, STDIN, Arg, Reader, Unreadable, as_cat, first_words, option_value, option_values, options, positional, printed,
                    shell_options, told)
from .system import DATABASES
from .tasks import MAKEFILES, TASK_FILES, Makefile, package_scripts

FETCHERS = {"curl", "wget", "http", "https", "xh", "aria2c", "axel", "lynx", "w3m", "links", "fetch"}
DECODERS = {"base64", "base32", "xxd", "uudecode", "openssl", "gpg"}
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
GOES_ON = Pattern(r"(?m)(?:^|[;|])[^\S\n]{0,99}:?(?:\.read|\\ir?|\\\.|source|so|load|@include)\s+[\"']?([^\s\"';]+)")
MAX_FILE = 200_000
MAX_READ = 600_000               # characters of all code that a command starts, and a thousand for each piece of it
OR = "\x1e"                     # in the text of a draft: between what one shell and what another one would have written there
# They do what a file, an option or their input says; a download there is code that nobody has read…
OBEYS = {"crontab": "", "at": "f", "batch": "", "make": "f", "gmake": "f", "just": "f", "ninja": "f", "awk": "f", "gawk": "f", "mawk": "f",
         "sed": "f", "vim": "Ssu", "vi": "Su", "nvim": "Ssu", "emacs": "lq", "gdb": "x", "lldb": "s", "expect": "f", "tclsh": "", "R": "f",
         "Rscript": "", "irb": "", "ghci": "", "ex": "Su", "ed": "", **dict.fromkeys(LANGUAGES, "")}
INPUT_IS_CODE = {"at", "batch", "crontab", "gdb", "lldb", "ex", "ed"}          # whatever else they are given
# Programs that can start others from a language of their own: the options that name a file with it, and how many plain words may name one.
OWN_SCRIPTS = {**{language: ("l" if language == "guile" else "", words) for language, words in LANGUAGES.items()},
               "awk": ("f", 0), "gawk": ("f", 0), "mawk": ("f", 0), "sed": ("f", 0), "vim": ("Ssu", 0), "vi": ("Su", 0), "nvim": ("Ssu", 0), "ex": ("Su", 0),
               "ed": ("", 0), "emacs": ("l", 0), "gdb": ("x", 0), "lldb": ("s", 0), "expect": ("f", 1), "tclsh": ("", 1), "psql": ("f", 0), "mysql": ("", 0),
               "mariadb": ("", 0), "sqlite3": ("", 0), "dc": ("f", 9), "lftp": ("f", 0), "ftp": ("", 0), "sftp": ("b", 0)}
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


class Scripts:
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
        else:
            hidden = next((a for a in given if a.dynamic), None)
            within = run.subs if hidden is not None else []
        if any(FURTHER.fullmatch(a.text) for a in run.args + run.reads):                              # sh /dev/fd/3 3< x
            names += run.others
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
            self.language(text, prog, depth)
            for name in GOES_ON.findall(text)[:20]:
                self.script(Arg(name), judge, run, files, reader)
        letters, words = OWN_SCRIPTS[prog]
        named = list(option_values(run.args, letters, "file script source eval load init-file batch")) + positional(run.args, letters)[:words]
        told_here = "\n".join(t for a in run.args for word in a.texts for t in held(word))
        for a in named + run.reads + [Arg(name) for name in GOES_ON.findall(told_here)[:20]]:
            if not STDIN.fullmatch(a.text):
                self.script(a, judge, run, files, reader)
        if any(STDIN.fullmatch(a.text) for a in named) or not named:
            for text in [run.stdin] if run.stdin else [t for r in run.pipe_from for t in printed(r) or ()]:
                judge(text)

    def own_text(self, text, prog, depth):
        """What a program for one of these does besides its own work: it starts others, writes files, deletes data."""
        file, self.file = self.file, None                       # that is the name of this text, and not of the commands in it
        for letter, command in actions(text) if prog == "sed" else [("e", c) for c in escapes(text)] if prog not in LANGUAGES else ():
            if letter in "es" and command:
                self.shell(command, depth + 1)
            if letter == "s":
                self.ask_command("unreadable", "The code this runs is only known when it runs", "Write the command out in full.")
        self.file = file
        if prog == "sed":
            self.sed_files(text, self.at)
        elif prog in DATABASES:
            self.changes_data(text)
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
        return {*self.drafts, *self.copies, *files, *self.ctx.session.get("wrote", {})}

    def script(self, arg, judge, run, files, reader, by_name=False):
        """A file that is run; `judge` gets its text. Where a part of its name is only known when it runs, the files of this session
        that fit the rest are read."""
        if arg.dynamic and not TOOL_HOME.fullmatch(arg.text) and (nothing_else(arg) or not run.subs) or re.match(r"/dev/fd/\d", arg.text):
            self.ask_command("unreadable", "Which script this runs is only known when it runs", "Write its path out.")
        if run.remote == "container":              # the folder of a script may be one of this machine
            arg = containers.Shared(run.outer, self.ctx.home).here(arg.text, run.folder) or arg
        known, paths = self.of_this_session(files), self.places_of([arg], reader)
        paths += [p + end for p in paths for end in IMPLIED if p + end in known]
        for text in arg.texts:
            rest = re.split("[$%s]" % HOLE, text)[-1]
            if rest != text and "/" in rest:
                paths += [p for p in known if p.endswith(rest[rest.index("/"):])]
            elif arg.glob:
                paths += [p for p in known if any(fnmatch.fnmatchcase(p, self.absolute(text, cwd or NOWHERE)) for cwd in reader.cwds)]
        for path in dict.fromkeys(paths):
            self.written_code(path, files, judge, by_name and not run.remote)

    def unseen(self, upstream):
        """The first download or decoder among these runs: nobody has seen what comes out of it."""
        return next((r for r in upstream if r.name in FETCHERS or decodes(r)), None)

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
            texts, words = printed(last), positional(last.args) + last.reads
            if texts is not None:
                for text in texts:
                    judge(text)
            elif last.name != "cat" or any(w.dynamic for w in words):
                self.ask_command("unreadable", "The code this runs is only known when it runs (it comes from %s)"
                                 % plain_name(last.prog, 30), "Save it to a file and read it first.")
            elif words:
                for a in words:
                    self.script(a, judge, last, files, reader)
            elif last.stdin is not None:
                judge(last.stdin)
            else:
                self.piped_code(last.pipe_from, judge, files, reader)

    def language(self, text, language, depth, args=None, run=None):
        """Judge a text as the program that would run it reads it. When it is started by itself, its first line names that program.
        `args`: the words that it is given. `run`: the program that starts it."""
        if language is None:
            first = SHEBANG.match(text)
            language = {"uv": "python"}.get(first.group(1), first.group(1)) if first else "sh"
        case = tuple(self.at), text, language, self.only_denials, repr((args, sorted(run.env.items()) if run and language in SHELLS else "")), run and run.remote
        if case in self.understood:
            return
        self.understood |= {case}
        if language in SHELLS:
            self.shell(text, depth + 1, args, run)
        elif language in OWN_SCRIPTS:
            self.own_text(text, language, depth)
        else:
            self.code(text, depth + 1, language)

    def text_of(self, path):
        """What is in a file; None when it cannot be read."""
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read(MAX_FILE + 1)
        except OSError:
            return None
        if len(text) > MAX_FILE:
            self.stops_reading("This runs %s, which is longer than SENTINEL reads" % clean(path, 90))
        return text[:MAX_FILE]

    def written_code(self, path, files, judge, by_name=False):
        """A file that this session wrote or downloaded is read before something runs what is in it; `judge` gets its text.
        `by_name`: it knows where it lies, by $0 or __file__."""
        wrote = self.ctx.session.get("wrote", {})
        origin = self.copies.get(path) or wrote.get(path) or ""
        if origin.startswith("net:"):
            self.ask_command("downloaded-code", "This runs a file downloaded in this session from %s" % clean(origin[4:], 60),
                             "Read it first and tell the user what it does.")
        if path in files:
            self.add("deny", "remote-exec", "This downloads code from %s and runs it in the same step" % clean(files[path], 60),
                     fix="Download it, read it, then ask to run it.")
        elif path in self.drafts or origin:
            text = self.drafts[path] if path in self.drafts else self.text_of(path)
            if text is not None:
                for reading in text.split(OR):
                    self.file = path if by_name else None
                    judge(reading)
                    self.file = None
            elif path in self.drafts:
                self.ask_command("unreadable", "This writes a script and runs it in the same step", "Write it first, then run it.")
        else:
            folder = next((v for k, v in list(self.cloned.items()) + list(wrote.items()) if v.startswith("net:") and is_within(path, k)), None)
            if folder and not self.ctx.wanted("link:" + folder[4:], "run:"):
                self.ask_command("downloaded-code", "This runs a file from %s, which was downloaded in this session" % clean(folder[4:], 80),
                                 "Read it first and tell the user what it does.")
            elif not folder and self.unpacks and not os.path.lexists(path):
                self.ask_command("downloaded-code", "This downloads or unpacks something and runs a file from it in the same step",
                                 "Unpack it first, read the file, then ask to run it.")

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

    def note_draft(self, run, prog, reader):
        """Text that this command puts in a file: cat > x <<EOF, echo … > x, printf … | tee x."""
        targets = [t for t in run.writes + (positional(run.args) if prog in ("tee", "sponge") else []) if not NO_FILE.fullmatch(t.text)]
        if not targets or prog in FETCHERS:
            return
        texts = fed_texts(run) if prog in ("tee", "cat", "sponge") else printed(run)
        for path in self.places_of(targets, reader):
            before = self.drafts.get(path, "")
            both = [b + "\n" * bool(b) + t for b in before.split(OR) for t in texts] if texts and before is not None else []
            self.drafts[path] = OR.join(both) if 0 < len(both) <= MAX_CHOICES else None

    def places_of(self, targets, reader):
        return [self.absolute(text, cwd or NOWHERE) for t in targets for text in t.texts if not re.search("[$%s]" % HOLE, text) for cwd in reader.cwds]

    def note_download(self, run, prog, reader, files):
        """Which files hold something from the network, so that running them is noticed."""
        if prog in ("tar", "bsdtar", "unzip", "7z", "cpio", "unrar", "degit", "tiged", "giget") \
                or prog == "gh" and run.words()[:2] in (["release", "download"], ["repo", "clone"]):
            self.unpacks = True
        targets, hosts = list(run.writes), []
        if prog == "curl":
            opts, words = options(run.args, "AbcCdDeEFHKmoPQrTtuUwxXyYz", CURL_LONG)
            hosts = [detect.host_of(w.text) for w in words + [v for n, v in opts if n == "url" and v is not None]]
            out = [v for n, v in opts if n in ("o", "output") and v is not None]
            if not out and any(n in ("O", "remote-name", "J", "remote-name-all") for n, _ in opts):
                out = [Arg(os.path.basename(w.text.split("?")[0]) or "index.html") for w in words]
            targets += out
        elif prog == "wget":
            opts, words = options(run.args, "aABDeGiIloOPQRtTUwX", WGET_LONG)
            hosts = [detect.host_of(w.text) for w in words]
            targets += [v for n, v in opts if n in ("O", "output-document") and v is not None] or \
                [Arg(os.path.basename(w.text.split("?")[0]) or "index.html") for w in words]
        elif prog in FETCHERS:
            hosts = [detect.host_of(a.text) for a in run.args if "://" in a.text]
        elif prog in COPIES:
            self.note_copy(run, reader, files)
            return
        else:
            feeder = next((r for r in run.feeds() if r.name in FETCHERS), None)
            if feeder is None:
                return
            hosts = [detect.host_of(a.text) for a in feeder.args if "://" in a.text]
            targets += positional(run.args) if prog in ("tee", "sponge") else \
                [Arg(a.text[3:], a.dynamic) for a in run.args if a.text.startswith("of=")] if prog == "dd" else []
        host = next((h for h in hosts if h), "an unknown address")
        for path in self.places_of(targets, reader):
            files[path] = host
            self.drafts.pop(path, None)

    def note_copy(self, run, reader, files):
        """A copy is what the file was: written or downloaded in this session, or in this command."""
        wrote = self.ctx.session.get("wrote", {})
        for source, target in copied(run):
            for old in self.places_of([source], reader):
                below = [p for p in self.of_this_session(files) if p == old or p.startswith(old + "/")]
                for a, new in itertools.product(below, self.places_of([target], reader)):
                    came = wrote.get(a) or self.copies.get(a)
                    for b in (new + a[len(old):], os.path.join(new, os.path.basename(old)) + a[len(old):]):
                        for known in (files, self.drafts):
                            if a in known:
                                known[b] = known[a]
                        if came:
                            self.copies[b] = came
                            self.drafts.setdefault(b, self.text_of(a))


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


def fed_texts(run):
    """What a program may read on its input, when the command spells it out; else None."""
    source = run.pipe_from[-1] if run.pipe_from and run.stdin is None else run
    if source is run or source.name in ("cat", "tee") and not positional(source.args):
        return None if source.stdin is None else [source.stdin]
    return printed(source)


def nothing_else(arg):
    """Is this text nothing but the result of something computed?"""
    return any(re.fullmatch(r"[\s\"';]*(?:%s|\$(?:\w+|\?)%s?)[\s\"';]*" % (HOLE, HOLE), t) for t in arg.texts)


def decodes(run):
    return run.prog in DECODERS and (run.prog not in ("base64", "base32") or any(
        re.fullmatch(r"-[a-zA-Z]*[dD]|--decode", a.text) for a in run.args))
