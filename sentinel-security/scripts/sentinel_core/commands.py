"""Shell commands: which rules look at each program in them, and what the parts add up to."""
from __future__ import annotations

import copy
import os
import re

from . import chat, containers, detect, places, seen
from .common import Pattern, clean, digest
from .context import matches, nice_path, own_call, read_plainly, source_name, started, written_out
from .files import NAMES_ONLY, PATTERN_FIRST, Files, edits, from_bucket, given_names, new_keys, opens
from .network import BY_NAME, EDITORS
from .outline import plain_name
from .policy import match_host
from .records import command_key
from .scripts import FETCHERS, decodes
from .programs import CONTAINERS, INTERPRETERS, PYTHONS
from .shell import DECLARE, HOLE, SHELLS, Arg, Unreadable, option_value, option_values, options, over_ssh, positional, told
from .system import AGENTS, System
from .tasks import TASK_FILES

# The words that sentinel.py knows. Looking changes nothing.
LOOKS = {"status", "rules", "pending", "report", "verify", "score", "check", "help"}
CHANGES = {"approve", "reject", "forget", "allow", "block", "note", "stop", "resume", "trust", "accept", "init", "remove"}
READERS = {"cat", "head", "tail", "less", "more", "wc", "ls", "stat", "jq", "diff", "grep", "rg", "file", "sha256sum",
           "echo", "printf", "test", "[", "basename", "dirname", "realpath", "cd", "tree", "du", "sort", "cut"}
# Other programs that leave the files they are given as they are.
LEAVES_AS_IS = READERS | (NAMES_ONLY - {"touch", "mkdir", "chmod", "chown", "rmdir"}) | SHELLS | {
    "source", ".", "eval", "git", "gh", "code", "cursor", "subl", "open", "xdg-open", "bat", "batcat", "nl", "strings", "xxd", "od", "md5sum", "cmp",
    "comm", "uniq", "shellcheck", "egrep", "fgrep", "ag", "ack", "tac", "rev", "hexdump", "find", "fd", "sudo", "xargs", "curl", "wget"}
GIT_READS = {"add", "commit", "status", "diff", "log", "show", "blame", "ls-files", "check-ignore", "grep", "rev-parse"}
RECURSIVE = {"grep": "rR", "egrep": "rR", "fgrep": "rR", "rg": "u.", "ag": "ua", "ack": ""}
# With one of these a program that looks would write a file or start another program.
NOT_LOOKING = {name: Pattern(rx) for name, rx in {
    "sort": r"-[^-]*o.*|--(?:o|co).*", "git": r"--(?:ou|ext|textconv).*", "rg": r"--(?:pre(?:=.*)?|hostname-bin.*)", "tree": r"-[^-]*o.*|--output.*",
    "file": r"-[^-]*C.*|--compile", "less": r"\+.*|-[^-]*[oOkT].*|--(?:log|LOG|lesskey|tag).*", "more": r"\+.*"}.items()}
# These print all variables when they are given no name, also with these options.
ALL_VARIABLES = {"printenv": {"0", "null"}, "export": {"p"}, "declare": {"p", "x"}, "typeset": {"p", "x"}, "set": set()}
PRINTERS = {"cat", "less", "more", "sort", "uniq", "tee", "head", "tail", "tac", "rev", "nl", "column", "bat", "batcat", "tr", "base64", "xxd", "od",
            "hexdump", "echo", "printf"}
# The words with which a program only shows what it would do.
DRY_RUN = {"npm": ("--dry-run", "--dry-run=true"), "pnpm": ("--dry-run", "--dry-run=true"), "yarn": ("--dry-run", "-n"), "cargo": ("--dry-run", "-n"),
           "uv": ("--dry-run",), "poetry": ("--dry-run",), "aws": ("--dryrun", "--dry-run"), "gsutil": ("-n",), "s3cmd": ("--dry-run", "-n"),
           "rclone": ("--dry-run", "-n", "--dry-run=true"), "helm": ("--dry-run", "--dry-run=true", "--dry-run=client", "--dry-run=server"),
           "kubectl": ("--dry-run=client", "--dry-run=server"), "oc": ("--dry-run=client", "--dry-run=server")}
# Options of those programs that take no value, so that the word after them is one of its own.
SWITCHES = set("""json provenance force f ignore-scripts workspaces ws recursive r report-summary verbose v vv quiet q silent s allow-dirty locked
offline frozen all-features delete size-only exact-timestamps follow-symlinks only-show-errors wait keep-history ignore-not-found now progress P all
m""".split())
RCLONE_READS = {"ls", "lsd", "lsl", "lsf", "lsjson", "size", "tree", "check", "cat", "version", "about", "listremotes", "hashsum", "md5sum", "sha1sum",
                "help"}
# Running one of these because a page says so does no harm: it builds, tests or starts the project, or clears what it built.
_TARGET = r"(?:ci|test|tests|t|start|build|lint|check|types?|typecheck|dev|format|unit|e2e)(?::[\w-]{1,20}){0,2}"
_BUILT = r"(?:\./)?(?:node_modules|dist|build|out|target|coverage|\.next|\.nuxt|\.cache|\.turbo|\.venv|venv|__pycache__|\.pytest_cache|package-lock\.json)/?"
ORDINARY = Pattern("|".join((
    r"(?:npm|pnpm|yarn|bun) (?:install|i|(?:run )?" + _TARGET + r")", r"(?:npx )?(?:tsc|eslint|prettier|jest|vitest|playwright test)(?: \.| --[a-z]{2,12}){0,3}",
    r"git (?:status|diff|log|pull|fetch|branch|add (?:\.|-a))", r"make(?: " + _TARGET + r"| all)?", r"rm -rf?(?: " + _BUILT + r"){1,5}",
    r"(?:python3? -m |(?:poetry|uv|pipenv) run )?pytest(?: -\w+)?", r"python3? -m venv \.?\w{1,20}", r"(?:source|\.) \.?venv/bin/activate",
    r"pip3? install -r requirements(?:[-_/]dev)?\.txt", r"pip3? install -e \.", r"(?:poetry|pipenv|composer|bundle) install", r"uv sync",
    r"python3? manage\.py (?:test|check|runserver|makemigrations|showmigrations|migrate)", r"cargo (?:build|test|run|check|fmt|clippy)(?: --release)?",
    r"go (?:build|test|vet) \./\.\.\.", r"go mod tidy", r"docker[ -]compose (?:up|build|logs|ps|pull|start|stop|restart|down)(?: -[df])?",
    r"(?:(?:\./)?bin/|bundle exec )?(?:rails|rake) (?:server|s|console|c|test|routes|dev:cache|db:(?:create|migrate|seed|prepare|setup)|(?:generate|g) [\w: ]{1,200})",
    r"(?:bundle exec )?rspec", r"php artisan (?:migrate|serve|test|key:generate|route:list)", r"(?:mvn|\./mvnw)(?: clean)?(?: (?:install|package|test|verify|compile))?",
    r"(?:gradle|\./gradlew)(?: clean)?(?: (?:build|test|check|assemble|run))?", r"dotnet (?:build|test|restore|run)", r"swift (?:build|test)",
    r"flutter (?:pub get|run|test|analyze|doctor|clean|build \w{1,20})", r"mix (?:deps\.get|test|compile|phx\.server)", r"terraform (?:init|plan|validate|fmt)")))
INSTALLS = Pattern(r"(?:(?:npm|pnpm|yarn|bun|cargo|composer|poetry|uv) (?:install|i|add|require)|(?:uv )?pip3? install|python3? -m pip install|gem install|brew install)"
                      r"((?: -(?:d|e|g|u|-save-dev|-save|-dev|-global|-upgrade|-save-exact))*)((?: [@\w][\w@./^~=<>-]*)+)")
# These give a program the variables in a file: --env-file .env.
LOADS_ENV = CONTAINERS | {"node", "bun", "deno", "tsx", "uv", "dotenv", "dotenvx", "pipenv", "poetry", "npx"}
# What a container can do to a file of this machine.
TO_FILES = Pattern(r"destroy.*|self-tamper|secret-(?:file|store)|path-outside|persistence|settings-change|memory-.*|hardcoded-secret")


class Commands(Files, System):
    """Part of Rules: a command as a whole, and the files its programs name."""

    def shell(self, command, depth=0, args=(), starter=None):
        """Judge the commands of a shell. `args`: what it is given as $1, $2 and so on; None when nobody knows. `starter`: the run
        that starts it, when it is a script."""
        ctx = self.ctx
        if depth == 0:
            self.command = command
        elif self.too_much(command, depth):
            return
        if re.search(r":\s*\(\)\s*\{\s*:\s*\|\s*:\s*&?\s*\}", command):
            self.add("deny", "destroy-critical", "This is a fork bomb: it takes the machine down")
        reader, at = read_plainly(ctx.cli, self.at[-1], ctx.home, args, self.at), self.at
        if starter:
            reader.receive(starter)
            reader.made_by["@"] = starter.behind()
        try:
            runs = reader.read(command)
            for r in reader.runs if starter and starter.remote else ():             # a script that runs in a container
                r.remote, r.outer = r.remote or starter.remote, r.outer or starter.outer
        except Unreadable as exc:
            self.add("ask", "unreadable", "SENTINEL could not read this command (%s)" % exc,
                     fix="Split it into simpler commands.")
            self.injected_command(command)
            self.code(command, language="sh")
            return
        except RecursionError:
            self.add("deny", "unreadable", "This command is nested too deeply to check")
            return
        outer, self.reader = self.reader, reader if depth == 0 else self.reader
        try:
            files = {}               # path -> host, for what this command downloads
            here = [r for r in runs if not r.remote]
            acts = [r for r in here if not looks(r) and not self.own_command(r, reader, depth)]
            if acts:
                self.injected_command(command)
            away = [r for r in reader.runs if r.remote]
            for run in here + away:
                if run in acts and len(here) > 1 or run.remote and not looks(run):
                    self.injected_command(" ".join([run.path or run.prog] + run.words()), "`%s`, part of this command," % plain_name(run.prog, 40))
            for run in here:
                self.at = reader.cwds = run.cwds or reader.cwds
                self.run(run, reader, files, depth)
            if away:
                here += self.elsewhere(away, reader, files, depth)
        finally:
            self.reader, self.at = outer if depth else self.reader, at
        if depth == 0:
            self.combinations(command, here)

    def elsewhere(self, runs, reader, files, depth):
        """What runs in a container or on another machine has other files, and neighbours of its own. What `containers` says counts like
        here, and so does what a container does to the folders it shares. Returns the runs whose output comes back to this machine."""
        there, files, shares = self.like_this(self.reader), dict(files), {}
        for run in runs:
            before, view = len(there.d.findings), reader
            reader.cwds = run.outer and run.outer.cwds or reader.cwds          # what containers share has names of this machine
            shared = shares[id(run.outer)] = shares.get(id(run.outer)) or containers.Shared(run.outer, self.ctx.home)
            if run.remote == "machine":           # nobody here knows its folders
                view = copy.copy(reader)
                view.cwds = [run.folder or "/" + HOLE]
            there.at = view.cwds
            there.run(run, view, files, depth)
            found = [f for f in there.d.findings[before:] if not any(f.rule == c.rule and f.why == c.why for c in there.certain)]
            if shared.folders:
                view = copy.copy(reader)
                view.cwds = shared.cwds(run.folder, self.ctx.project)
                near = self.like_this(view)
                near.at = view.cwds
                near.touches(shared.program(run), view)
                there.secrets_read += near.secrets_read
                there.certain += [f for f in near.d.findings if TO_FILES.fullmatch(f.rule)]
                told_here = {"secret-file", "secret-store"} & {f.rule for f in near.d.findings} and {"secret-file", "secret-store"}
                found = [f for f in found if f.rule not in told_here | {f.rule for f in near.d.findings}]          # with the names that files have here
            self.count(found, run.remote)
        for f in there.certain:
            self.add(f.level, f.rule, f.why, f.key, f.fix, f.settle)
        self.certain += there.certain
        there.sends, before = [h for h in there.sends if h is None or not containers.NEIGHBOUR.fullmatch(h)], len(there.d.findings)
        there.combinations(self.command or "", runs, reader.runs)
        self.count(there.d.findings[before:], runs[0].remote)
        for key in there.d.uses:
            self.use(key)
        self.nested, self.understood = there.nested, there.understood
        self.sends += there.sends
        read_here = {id(x) for r in reader.runs if not r.remote for x in r.feeds()}
        back = [r for r in runs if id(r) in read_here]
        self.secrets_read += there.secrets_read if back else []
        return back

    def like_this(self, reader):
        """Rules for a part of this command that is judged on its own. What the command wrote before is known there."""
        part = type(self)(self.ctx)
        part.command, part.reader, part.nested, part.understood = self.command, reader, self.nested, self.understood
        part.drafts, part.copies, part.only_denials = dict(self.drafts), dict(self.copies), self.only_denials
        return part

    def count(self, findings, kind):
        """Take over what counts of the findings about a container or another machine."""
        for f in findings:
            level = containers.counts(f, kind)
            if level:
                named = f.why.startswith(tuple(containers.WHERE.values())) or re.match("net-|email-|learned|command-inj", f.rule)
                self.add(level, f.rule, f.why if named else containers.WHERE[kind] + f.why, f.key, f.fix, f.settle)

    def touches(self, run, reader):
        """What a program in a container does to files that this machine has too."""
        prog, drafts = run.name, set(self.drafts)
        self.guard_mentions(run, prog)
        self.secret_mentions(run, prog, reader)
        self.listed(run, reader)
        handler = getattr(Files, "p_" + prog.replace("-", "_"), None)
        if handler:
            handler(self, run, reader)
        else:
            self.lasting_mentions(run, prog, reader)
        self.output_option(run, prog, reader)
        kind, given = told(prog, run.args) if prog in INTERPRETERS and prog not in SHELLS else ("", [])
        for text in [t for a in given for t in a.texts] if kind == "code" else [run.stdin] if kind == "input" and run.stdin else []:
            self.code(text, 1, prog)
        for target in run.writes:
            self.write_target(target, reader)
        self.note_draft(run, prog, reader)
        for path in set(self.drafts) - drafts:
            if self.drafts[path] is not None:
                self.write_path(path, self.drafts[path], whole=True)

    def combinations(self, command, runs, among=None):
        """A secret and a way out in the same command. `among`: all that it runs, when these are only some."""
        reads_env = any(r.prog in ("env", "printenv") or lists_variables(r) or shows_container(r) and any(r is x for y in among or runs for x in y.feeds())
                        for r in runs)
        # user@host is only in the list when the person typed it.
        outside = [h for h in self.sends if h is None or not ("@" in h or match_host(h, self.ctx.policy.network_allow)
                                                             or self.ctx.wanted("host:" + h))]
        what = self.secrets_read[0] if self.secrets_read else "the environment variables" if reads_env else None
        if self.sends and what:
            if outside:
                self.add("deny", "secret-exfil", "This would send %s to %s" % (clean(what, 80), outside[0] or
                                                                              "a destination that is not written out"))
            else:
                self.ask_command("secret-send", "This sends data out in the same command that reads %s" % clean(what, 80))
        kind = detect.find_secret(command)
        if self.sends and kind:
            if outside:
                self.add("deny", "secret-in-args", "This would send a credential (%s) to %s"
                         % (kind, outside[0] or "a destination that is not written out"))
        elif not self.sends and any(lists_variables(r) and shows_all(r, among or runs) for r in runs):
            self.add("ask", "env-dump", "This prints every environment variable, secrets included", command_key(command),
                     "Ask for the one variable that is needed, or list only the names.")
        elif not self.sends and any(shows_container(r) and shows_all(r, among or runs) for r in runs):
            self.add("ask", "env-dump", "This prints the variables of a container, secrets included", command_key(command),
                     "docker inspect --format shows one part, docker compose config --quiet only checks the file.")
        for path, text in self.drafts.items():       # echo … > FILE is asked about like Write
            if text is not None:
                self.write_path(path, text, whole=True)

    def injected_command(self, command, shown="This exact command", planted=False):
        """Is this written out in a text that tried to give the agent orders? Did an attack quote it before?
        `planted`: it is only written into a file; somebody who examines the attack does that too."""
        session, words = self.ctx.session, " ".join(command.split()).lower()
        installs = INSTALLS.fullmatch(words)
        if len(words) < 8 or all(ORDINARY.fullmatch(w) for w in re.split(r" ?(?:&&|;) ?", words)) or installs and all(
                self.ctx.familiar("package:" + detect.normal_package(w)) for w in installs.group(2).split()):
            return                                   # what is in use anyway; the rule for packages looks at the names
        key = "run:" + digest(words)
        level, marked = seen.quoted(session, command)
        typed = chat.said(session, command) if level or key in self.ctx.blocks else 0
        if level > (seen.WEAK if planted else 0) and not (typed and (level < seen.STRONG or typed < marked["n"])):
            source = seen.source_of(session, marked)
            if level == seen.STRONG and not typed and not planted:
                self.dictated.append((key, source))
                self.add("deny", "command-injected", "%s is written in %s, in a passage that tries to give the agent orders" % (shown, source_name(source)),
                         fix="It runs if the user writes it in the chat.")
            else:
                self.add("ask", "command-injected", "%s is written in %s, and that text may be trying to steer the agent" % (shown, source_name(source)),
                         fix="It runs without a question if the user writes it in the chat.", settle="command-injected " + key)
        elif key in self.ctx.blocks and not typed:
            block = self.ctx.blocks[key]
            self.add("ask", "learned-block", "%s was planted in an attack before (%s)" % (shown, block["id"]),
                     fix="If it is needed after all, a person can run: sentinel.py forget %s." % block["id"], settle="learned-block " + key)

    def own_command(self, run, reader, depth):
        """SENTINEL's own commands: is this one that only looks? Those that change the rules have to stand alone,
        for a person to see the whole of them; hook takes care of them then."""
        cwds = run.cwds or reader.cwds
        given = own_call(run, self.ctx.cli, cwds)
        words = started(run, self.ctx.cli, cwds) if given is None else given
        other = own_call(run, self.ctx.other_cli, cwds) if words and given is None and not depth else None
        if other and other[0].text not in ("hook", "init"):
            return other[0].text in LOOKS                   # the gateway of that program asks the person about it, and nobody else could
        if given is None and words is not None and changes(words):
            self.add("deny", "control", "This starts another copy of SENTINEL, or this one in a way that a person cannot check",
                     fix="Write the command of SENTINEL plainly: python3 %s, and what it shall do." % clean(self.ctx.cli, 200))
        elif given is None and hides_own_call(run, cwds) and (depth or "sentinel" in self.command) or depth and given and changes(given):
            self.add("deny", "control", "A script or another program may not give SENTINEL commands, and none may be hidden",
                     fix="Type the command of SENTINEL on its own, with its whole path.")
        elif given and changes(given):
            self.d.control.append((run, given, len(reader.runs) == 1 and cwds == [self.ctx.cwd]))
        return given is not None and (given[0].text if given else "help") in LOOKS

    def run(self, run, reader, files, depth):
        ctx, prog, args = self.ctx, run.name, run.args
        module = told(prog, args) if prog in PYTHONS else ("", [])
        if module[0] == "module" and module[1] and module[1][0].text in ("pip", "pipx", "uv", "twine"):
            return self.run(run.like(module[1][0].text, module[1][1:]), reader, files, depth)

        self.environment(run, depth)
        if prog in ("pwsh", "powershell", "cmd", "osascript"):
            self.ask_command("unreadable", "SENTINEL cannot read %s scripts yet, so a person has to look at this one" % prog)
        if run.dynamic and prog not in SHELLS and prog != "eval":
            makers = run.subs + (run.made if HOLE in run.path else [])
            if self.unseen([x for r in makers for x in [r] + r.feeds()]) is not None:
                self.add("deny", "remote-exec", "The name of the program to run is downloaded or decoded")
            self.ask_command("unreadable", "Which program this runs is only known when it runs (%s)" % clean(run.path, 60),
                             "Write the program's name out.")
        self.power(run, prog)
        for pattern in ctx.policy.commands_deny:
            if matches(pattern, run):
                self.add("deny", "command-denied", "The policy forbids `%s`" % clean(pattern, 60))
        for pattern in ctx.policy.commands_ask:
            if matches(pattern, run) and not only_tries(run) and not from_bucket(run):
                self.ask_command("command-asks", "`%s` is hard to undo or publishes something" % clean(pattern, 60))

        named_by = run.made + (run.via.pipe_from if run.via else []) if prog in READERS else []        # f=$(… | base64 -d); cat $f
        if any(decodes(r) for r in run.subs) and prog not in SHELLS and prog not in DECLARE and prog not in (
                "eval", "source", ".", "echo", "printf", "[", "test") or any(decodes(x) for r in named_by for x in [r] + r.feeds()):
            self.ask_command("unreadable", "Part of this command is hidden by an encoding and only appears when it runs",
                             "Write it out in plain text.")
        if own_call(run, ctx.cli, reader.cwds) is not None:              # what follows are words for SENTINEL
            for target in run.writes:
                self.write_target(target, reader)
            return
        self.guard_mentions(run, prog)
        self.secret_mentions(run, prog, reader)
        self.listed(run, reader)
        self.runs_code(run, prog, files, depth, reader)
        handler = getattr(self, "p_" + prog.replace("-", "_").replace(".", "_"), None)
        if handler:
            handler(run, reader)
        elif prog in FETCHERS:
            self.generic_fetch(run)
        elif prog in ("nc", "ncat", "netcat", "telnet", "socat", "ftp", "lftp", "tftp"):
            self.raw_connection(run, prog)
        elif prog in ("dig", "nslookup", "host", "drill", "ping", "traceroute", "whois"):
            self.name_lookup(run)
        elif prog in ("npm", "pnpm", "yarn", "bun", "pip", "pipx", "uv", "uvx", "npx", "bunx", "pnpx", "gem", "cargo", "go",
                      "brew", "composer"):
            self.install(run, prog, reader)
        elif prog in BY_NAME:
            self.by_name(run, prog, reader)
        elif prog in EDITORS:
            for value in option_values(run.args, "", "install-extension"):
                self.package(detect.normal_package(value.text))
        elif prog in AGENTS:
            self.other_agent(run, prog)
        else:
            self.lasting_mentions(run, prog, reader)
            self.addresses(run)
        self.fetches_code(run, prog)
        if prog in TASK_FILES:
            self.runs_task(run, prog, files, reader, depth)
        self.output_option(run, prog, reader)
        self.prints_secrets(run, prog, reader)
        self.controls(run, prog, reader)
        for target in run.writes:
            self.write_target(target, reader)
        for target in run.reads + run.others + run.writes + args:
            m = re.search(r"/dev/(?:tcp|udp)/([^/\s]+)/", target.text)
            if m:
                self.raw_shell(run, m.group(1), reader)
        self.note_download(run, prog, reader, files)
        self.note_draft(run, prog, reader)

    # Mentions of paths that matter, in any argument of any program.

    def paths_in(self, run, prog, reader, args=None):
        skip = 1 if prog in PATTERN_FIRST and not option_value(run.args, "e") and not option_value(run.args, "f") and "--files" not in run.words() else 0
        # macOS: the empty word in sed -i '' s/a/b/ FILE belongs to -i.
        suffix = next((b for a, b in zip(run.args, run.args[1:]) if prog == "sed" and re.fullmatch(r"-[a-zA-Z]*i", a.text) and not b.text), None)
        for a in (run.args if args is None else args) + run.reads + run.others:
            if a is suffix or a.text.startswith("-") and len(a.text) < 3:
                continue
            if skip and not a.text.startswith("-") and a not in run.reads:
                skip -= 1
                continue
            for t in a.texts:
                if "://" in t or len(t) > 1000 or "\n" in t:
                    continue
                pieces = [t.partition("=")[2] if re.match(r"--?[\w-]+=", t) else t.lstrip("@")] + re.split(r"[=@:,]", t)
                if t.startswith("-") and not t.startswith("--"):
                    pieces.append(t[2:].lstrip("@="))
                for piece in dict.fromkeys(pieces):
                    if " " in piece and not piece.startswith(("/", "~", ".")):
                        continue                 # a sentence, such as a commit message
                    if piece.strip(HOLE) and piece not in (".", "..", "-"):
                        for cwd in reader.cwds:
                            yield a, self.absolute(piece, cwd or "/")

    def guard_mentions(self, run, prog):
        """Any command that names SENTINEL's own files, unless it only reads them."""
        words = positional(run.args, "Cc") if prog == "git" else []
        harmless = prog in READERS or prog in NAMES_ONLY - {"touch", "mkdir", "chmod", "chown", "rmdir"} or (
            bool(words) and words[0].text in GIT_READS)
        folders = run.cwds or (self.reader.cwds if self.reader else [self.ctx.cwd])
        args = run.args
        if prog == "find":                     # its -name and -path are patterns; p_find looks at those
            args = args[:next((n for n, a in enumerate(args) if a.text.startswith(("-", "(", "!"))), len(args))]
        marks = {".sentinel"} | {places.folded(os.path.basename(g)) for g in self.ctx.guard}
        inside = [f for f in folders if f and self.is_guard(f)]          # after cd .sentinel, policy.toml is enough to name it
        for a in args + run.reads + run.others + run.writes:
            text = places.folded(" ".join(a.texts))
            named = a.glob or any(m in text for m in marks)
            for t in a.texts if named or inside else []:
                for piece in {t} | set(re.split(r"[=@:,]", t)):
                    for cwd in folders if named else inside:
                        p = self.absolute(piece, cwd or "/")
                        if not (self.is_guard(p) and (named or p not in inside and self.has_own(p)) or a.glob and self.pattern_hits_guard(p)):
                            continue
                        if a in run.writes or not harmless or self.in_journal(p, a.glob):
                            self.add("deny", "self-tamper", "This touches SENTINEL's own files. The agent it guards may not "
                                     "change them", fix="Use `sentinel.py status`, `pending` or `report`.")
                            return

    def secret_mentions(self, run, prog, reader):
        args, names, read = run.args, prog in NAMES_ONLY or prog == "rg" and any(a.text == "--files" for a in run.args), None
        if prog in ("sudo", "doas", "xargs", "eval", "parallel") or prog in SHELLS:
            args = []                              # what matters is only what is fed to it with <
        judged = new_keys(run)                     # by output_option
        if prog in ("ssh", "scp", "sftp", "rsync", "ssh-add"):       # -i KEY uses the key without showing it
            judged = [option_value(run.args, "i")] + (over_ssh(run.args) if prog == "ssh" else [])          # that names files of the other machine
            if prog == "ssh-add":
                return
        if prog in ("awk", "gawk", "mawk", "vim", "vi", "nvim", "ed", "expect", "tclsh", "emacs"):
            self.code(" ".join(run.words()), language="awk" if prog.endswith("awk") else prog)      # these can start programs themselves
        if prog == "git" and not (positional(run.args, "Cc") and positional(run.args, "Cc")[0].text in
                                  ("add", "show", "cat-file", "diff", "commit", "grep", "blame", "stash")):
            return
        if prog in ("find", "fd", "fdfind"):
            return                                 # p_find and p_fd look at their folders
        if prog in RECURSIVE:
            flags = "".join(a.text for a in run.args if re.fullmatch(r"-[a-zA-Z.]+|--recursive|--hidden|--no-ignore", a.text))
            if prog in ("ag", "ack") or any(c in flags for c in RECURSIVE[prog]) and not flags.startswith("--no"):
                self.whole_home(positional(run.args, "efABCmgt")[0 if option_value(run.args, "e") else 1:] or [Arg(".")], reader.cwds)
        loads = {t for v in option_values(run.args, "f" if prog == "dotenv" else "", "env-file env-file-if-exists") for t in v.texts} if prog in LOADS_ENV else ()
        for a, p in self.paths_in(run, prog, reader, args):
            if any(a is x for x in judged):
                continue
            kind = places.secret_kind(p, self.ctx.policy)
            if kind == "file" and (prog in ("source", ".") or a.text in loads or a.text.startswith("--env-file") and a.text.partition("=")[2] in loads):
                self.secrets_read.append(nice_path(p, self.ctx))        # a program gets its variables; what prints or sends those is asked about
                self.loaded = self.loaded or prog in ("source", ".") and self.secrets_read[-1]
                continue
            if a.glob and kind != "store":
                kind = places.glob_may_hit_secret(p, self.ctx.policy) or kind
            if not kind:
                continue
            if names and a not in run.reads + run.others:
                read = any(map(opens, given_names(run, reader))) if read is None else read
                if not read:
                    continue
            if prog in ("cp", "mv", "install") and a is run.args[-1]:
                self.write_path(p)          # .env.example -> .env: creating one is fine, replacing it asks
                self.made.update(() if os.path.lexists(p) else (p,))
                continue
            if p in self.made and kind == "file" and edits(run):
                continue                    # … and so is filling in the new one
            self.secret(kind, p)

    def lasting_mentions(self, run, prog, reader):
        """A file that runs by itself later, or that holds the agent's settings, named to a program that may change it."""
        if prog in LEAVES_AS_IS or prog == "python" and option_value(run.args, "m") is not None:
            return
        for _, p in self.paths_in(run, prog, reader, run.args):
            if places.STARTUP.search(p) or places.is_settings(p) and p.endswith(("json", "config")):
                self.write_path(p)


def changes(given):
    """Could this call of sentinel.py change something? These are the words after its name; one that only the shell will know could be
    any. `hook` counts, because it takes whatever it is told for an event of this session: a prompt of the user, for example."""
    first = given[:1] if not given or not given[0].text.startswith("--project") else given[1:3]         # it wants the verb first, and says so
    return any(not written_out(a) or a.text == "hook" or a.text in CHANGES and all(x.text != "--help" for x in given) for a in first)


def hides_own_call(run, cwds):
    """Does Python start a file here that only the shell will know, with a word behind it that would change something in SENTINEL?"""
    args = list(run.args) if run.name == "python" else []
    while args and written_out(args[0]) and args[0].text.startswith("-"):
        option = args.pop(0).text
        if re.match(r"-[a-zA-Z]*[mc]", option):
            return False                       # what follows is a module or code, and no file
        if option in ("-W", "-X"):
            args = args[1:]
    hidden = bool(args) and (not written_out(args[0]) or None in cwds and os.path.basename(args[0].text) == "sentinel.py")
    return hidden and any(changes([a]) for a in args[1:])


def looks(run):
    """Does this program only look at things? Then running it changes nothing."""
    words = run.words()
    if run.writes or run.dynamic or run.env or any(a.dynamic for a in run.args):       # LD_PRELOAD=… runs code
        return False
    if run.prog not in READERS and not (run.prog == "git" and words[:1] in (["status"], ["diff"], ["log"], ["show"])):
        return False
    return not (run.prog in NOT_LOOKING and any(NOT_LOOKING[run.prog].fullmatch(w) for w in words))


def shows_all(run, runs):
    """Does everything this prints reach the screen or a file? `env | sort > x` does that, `env | grep PATH` and `x=$(env)` do not."""
    readers, before = [r for r in runs if any(run is x for x in r.feeds())], runs[max(0, runs.index(run) - 1)]
    if before.name in ("python", "virtualenv") and [a.text for a in before.args[-1:]] == [run.path]:
        return False                       # python3 -m venv env: a folder, which the reader takes for a program that python starts
    return all(r.name in PRINTERS for r in readers) and (bool(readers) or not run.sub)


def lists_variables(run):
    """Does this print every variable with its value? With a name, or with other options, these programs print something else."""
    opts, words = options(run.args, "uC", ("unset", "chdir"))
    names = {n for n, _ in opts}
    if run.prog == "env":                  # env with a program after it was read as that program
        return not names & {"i", "ignore-environment", "help", "version"}
    return run.prog in ALL_VARIABLES and not words and names <= ALL_VARIABLES[run.prog]


def shows_container(run):
    """docker inspect prints all variables that a container was given, and docker compose config those of the .env file."""
    if run.prog not in CONTAINERS:
        return False
    opts, words = options(run.args, "fHlcp", ("format", "type", "file", "env-file", "project-directory", "project-name", "profile", "context", "host"))
    words, names = [w.text for w in words], {n for n, _ in opts}
    if words[-1:] == ["config"] and (words[:1] == ["compose"] or run.prog.endswith("-compose")):
        return not names & {"q", "quiet", "services", "images", "volumes", "networks", "profiles", "models", "hash", "no-interpolate"}
    looked_at = words[2:] if words[:2] == ["container", "inspect"] else words[1:] if words[:1] == ["inspect"] and "type" not in names else []
    return not names & {"f", "format"} and any(not re.search("[:/]", w) for w in looked_at)          # node:22 is an image


def only_tries(run):
    """git clean -n, git push --dry-run, rclone ls: these show something and change nothing. The word has to be the program's own and
    stand by itself: in `git clean -fdx -e --dry-run` and `npm publish --tag --dry-run` it is the value of the option before it."""
    if run.prog == "git":
        opts = options(run.args, "Cceo", ("exclude", "git-dir", "work-tree", "namespace", "push-option", "receive-pack", "repo"))[0]
        return any(n in ("n", "dry-run") and v is None for n, v in opts) and not any(n == "no-dry-run" for n, _ in opts)
    texts = run.words()
    if run.prog == "rclone" and texts and texts[0] in RCLONE_READS:
        return not any(a.dynamic for a in run.args) and all(re.match(r"-|[\w.+@ -]+:|[^:]*$", t) for t in texts)
    words, tries = [""] + (texts[:texts.index("--")] if "--" in texts else texts) + [""], False
    own = DRY_RUN.get(run.prog, ()) if (run.prog != "yarn" or words[1] == "npm") and (run.prog != "gsutil" or "rsync" in words) else ()
    for before, word, after in zip(words, words[1:], words[2:]):
        complete = not before.startswith("-") or "=" in before or before.startswith("--no-") or before.strip("-") in SWITCHES
        if word in own and after != "false" and complete:
            tries = True
        elif re.match(r"--(?:no-)?dry-?run", word):       # --dry-run=false, --no-dry-run
            return False
    return tries

