"""Shell commands: which rules look at each program in them, and what the parts add up to."""
from __future__ import annotations

import contextlib
import copy
import os
import re

from . import chat, containers, detect, places, seen
from .common import Pattern, clean, digest
from .context import gateways, matches, nice_path, others_call, own_call, plainly, read_plainly, source_name, started, written_out
from .files import NAMES_ONLY, Files, chooses, edits, from_bucket, given_names, jq_program, new_keys, no_files, opens, pattern_first, searched
from .network import BY_NAME, EDITORS
from .outline import plain_name
from .policy import match_host
from .records import command_key
from .origins import FETCHERS
from .scripts import decodes
from .sed import actions
from .programs import CONTAINERS, INTERPRETERS, LANGUAGES, PRINTERS, PYTHONS, VI
from .shell import DECLARE, HOLE, KNOW_LISTS, NOWHERE, SHELLS, Arg, Unreadable, option_value, option_values, options, over_ssh, positional, sed_script, told
from .system import AGENTS, SHOWN, System, may_hold, only_names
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
# Of git, what shows, keeps or packs what is in the files it is given; the second need one of these options for it. The other commands name them only.
GIT_SHOWS = set("add show cat-file diff difftool commit grep blame annotate archive stash format-patch interpret-trailers merge-file".split())
GIT_SHOWS_WITH = {name: Pattern(rx) for names, rx in (
    ("log whatchanged reflog diff-tree diff-index diff-files", r"-(?:p|u|c|U\d*|L.*)|--(?:pat|uni|bin|rem|cc|dd).*"), ("hash-object", "-w"), ("update-index", "--(?:add|rep).*"),
    ("tag notes merge", r"-[a-z]*F.*|--file.*")) for name in names.split()}
# These name files only, but not with an option that has them read names from one: what is no name comes back in an error.
READS_NAMES = {"du": Pattern(r"--files0.*"), "file": Pattern(r"-[a-zA-Z0]*[fm].*|--(?:files-from|magic-file).*"), "tree": Pattern("--from.*")}
GIT_READS = {"add", "commit", "status", "diff", "log", "show", "blame", "ls-files", "check-ignore", "grep", "rev-parse"}
ON_TEXTS = set("echo printf cat jq yq grep egrep fgrep sed cut tr head tail sort uniq wc date seq base64 source .".split())        # they know no variables
RECURSIVE = {"grep": "rR", "egrep": "rR", "fgrep": "rR", "rg": "u.", "ag": "ua", "ack": ""}
# With one of these a program that looks would write a file or start another program.
NOT_LOOKING = {name: Pattern(rx) for name, rx in {
    "sort": r"-[^-]*o.*|--(?:o|co).*", "git": r"--(?:ou|ext|textconv).*", "rg": r"--(?:pre(?:=.*)?|hostname-bin.*)", "tree": r"-[^-]*o.*|--output.*",
    "file": r"-[^-]*C.*|--compile", "less": r"\+.*|-[^-]*[oOkT].*|--(?:log|LOG|lesskey|tag).*", "more": r"\+.*"}.items()}
# These print all variables when they are given no name, also with these options.
ALL_VARIABLES = {"printenv": {"0", "null"}, "export": {"p"}, "declare": {"p", "x"}, "typeset": {"p", "x"}, "set": set()}
ALL_BY_NAME = {name: Pattern(rx) for name, rx in {
    "cmake": r"-E environment", "tmux": r"(?:show-environment|showenv)(?: -\w+)*", "systemctl": r"(?:--?\w+ )*show-environment.*", "npm": r"(?:run|run-script) env",
    "yarn": r"(?:run )?env"}.items()}
# ps e and ps -E show the variables of programs. The letters and names of its options with a value.
PS_VALUES = "oOpCuUtgGsqkP", ("format", "pid", "ppid", "user", "User", "group", "Group", "tty", "sort", "cols", "columns", "rows", "lines", "sid", "quick-pid")
# ENVIRON of awk, gone through one by one or handed on as a whole.
ALL_OF_AWK = Pattern(r"\bin\s+ENVIRON\s*\)[\s\S]*\bENVIRON\s*\[\s*[^\"\s]|(?<!length)\(\s*ENVIRON\s*[,)]|,\s*ENVIRON\s*[,)]")
JQ = {"jq", "gojq", "jaq", "yq"}
JQ_WORD = Pattern(r"\$?[A-Za-z_]\w*(?:::\w+)*")
# What takes one variable out of the env of jq, or only names and numbers.
JQ_PART = Pattern(r"""\s*(?:(?:\.\s*)?\[\s*[^\]\s]|\.\w|\.\s*"|\(|\|\s*(?:\.\w|(?:\.\s*)?\[\s*[^\]\s]|\.\s*"|(?:has|keys|keys_unsorted|length|type)\b|\{[\s\w$",]*\}))""")
# Behind one of these, not all that is printed comes out of a pipe. Any other program may show it or send it away.
FILTERS = {"grep", "egrep", "fgrep", "rg", "ag", "ack", "awk", "gawk", "mawk", "sed", "cut", "wc", "mapfile", "readarray", "test", "[", "python", "node", "perl",
           "ruby", "php", "md5sum", "sha1sum", "sha256sum", "shasum", "b2sum", "cksum", "cmp", "diff", "comm", "join", "true"} | JQ
# The words with which a program only shows what it would do.
DRY_RUN = {"npm": ("--dry-run", "--dry-run=true"), "pnpm": ("--dry-run", "--dry-run=true"), "yarn": ("--dry-run", "-n"), "cargo": ("--dry-run", "-n"),
           "uv": ("--dry-run",), "poetry": ("--dry-run",), "aws": ("--dryrun", "--dry-run"), "gsutil": ("-n",), "s3cmd": ("--dry-run", "-n"),
           "rclone": ("--dry-run", "-n", "--dry-run=true"), "helm": ("--dry-run", "--dry-run=true", "--dry-run=client", "--dry-run=server"),
           "kubectl": ("--dry-run=client", "--dry-run=server"), "oc": ("--dry-run=client", "--dry-run=server")}
# Options of those programs that take no value, so that the word after them is one of its own.
SWITCHES = set("""json provenance force f ignore-scripts workspaces ws recursive r report-summary verbose v vv quiet q silent s allow-dirty locked
offline frozen all-features delete size-only exact-timestamps follow-symlinks only-show-errors wait keep-history ignore-not-found now progress P all
m""".split())
OWN_SWITCHES = {"cargo": {"workspace"}, "poetry": {"build", "skip-existing"}, "helm": {"debug"}}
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
# Programs that are given the variables in a file, --env-file .env, are many. These would show it, or could.
SHOWS = PRINTERS | READERS | set(INTERPRETERS) - {"node", "bun", "deno"} | {"awk", "gawk", "mawk", "sed", "perl", "curl", "wget"}
ENV_OPTION = {"dotenv": "fe", "dotenv-cli": "e", "dotenvx": "f", "npx": "e", "pnpm": "e", "bunx": "e", "foreman": "e", "honcho": "e", "heroku": "e"}
# These take .env when no option names a file.
ENV_LOADERS = {"dotenv", "dotenv-cli", "dotenvx", "env-cmd", "foreman", "honcho", "direnv"}
# These log in with the file that an option names, as `ssh -i KEY` does, and show nothing of it.
LOGIN_FILE = {name: opts for names, opts in (
    ("kubectl oc helm helmfile k9s flux argocd stern kustomize istioctl aws eksctl kind k3d doctl", "kubeconfig"),
    ("ansible ansible-playbook ansible-pull", "private-key key-file vault-password-file"),
    ("mysql mysqldump mysqladmin mysqlimport mysqlcheck mariadb mariadb-dump mariadb-admin", "defaults-file defaults-extra-file"),
    ("gcloud", "key-file cred-file"), ("apksigner", "ks")) for name in names.split()}
# What a container can do to a file of this machine.
TO_FILES = Pattern(r"destroy.*|self-tamper|secret-(?:file|store)|path-outside|persistence|settings-change|memory-.*|hardcoded-secret")


class Commands(Files, System):
    """Part of Rules: a command as a whole, and the files its programs name."""

    def shell(self, command, depth=0, args=(), starter=None, language="sh"):
        """Judge the commands of a shell. `args`: what it is given as $1, $2 and so on; None when nobody knows. `starter`: the run
        that starts it, when it is a script. `language`: the shell that its first line names."""
        ctx = self.ctx
        if depth == 0:
            self.command = command
        elif self.too_much(command, depth):
            return
        if re.search(r":\s*\(\)\s*\{\s*:\s*\|\s*:\s*&?\s*\}", command):
            self.add("deny", "destroy-critical", "This is a fork bomb: it takes the machine down")
        reader, at = read_plainly(ctx.cli, self.at[-1], ctx.home, args, self.at), self.at
        reader.poor = depth > 0 and language not in KNOW_LISTS and (starter is None or starter.prog not in KNOW_LISTS)
        file, self.file = self.file, None
        if file:                     # what $0 and ${BASH_SOURCE[0]} are in it
            reader.env["BASH_SOURCE"] = [file]
            if starter.prog not in ("source", "."):
                reader.name = Arg(file)
        if starter:
            reader.receive(starter.env, starter.behind())
            reader.made_by["@"] = starter.behind()
        try:
            runs = reader.read(command)
        except Unreadable as exc:
            self.add("ask", "unreadable", "SENTINEL could not read this command (%s)" % exc,
                     fix="Split it into simpler commands.")
            self.injected_command(command)
            self.code(command, language="sh")
            guess = command.replace(">!", ">") if len(command) < 20_000 else ""          # enough to see the worst
            for part in re.split(r"[;&|\n(){}`]+", guess, maxsplit=99):
                with contextlib.suppress(Unreadable, RecursionError):
                    reader.read(part)
            spare = 3_000
            for k, run in enumerate(reader.runs):
                spare -= (len(run.args) + 5) * max(1, len(run.cwds or ()))
                if spare < 0:                        # a person is asked in any case
                    del reader.runs[k:]
                    break
            runs = list(reader.runs)                 # also what a shell has run before it gets there
        except RecursionError:
            self.add("deny", "unreadable", "This command is nested too deeply to check")
            return
        for r in reader.runs if starter and starter.remote else ():             # a script that runs in a container
            r.remote, r.outer = r.remote or starter.remote, r.outer or starter.outer
        outer, self.reader = self.reader, reader if depth == 0 else self.reader
        try:
            files = self.downloads   # path -> host, for what this command downloads, also in what it starts
            here = [r for r in runs if not r.remote]
            acts = [r for r in here if not looks(r) and not self.own_command(r, reader, depth)]
            if acts or not runs:                 # a text in which the reader finds nothing may still run something
                self.injected_command(command)
            away = [r for r in reader.runs if r.remote]
            for run in here + away:
                if run in acts and len(here) > 1 or run.remote and not looks(run):
                    self.injected_command(" ".join([run.path or run.prog] + run.words()), "`%s`, part of this command," % plain_name(run.prog, 40))
            shared = self.put_by_containers(away, reader)
            for run in here:
                self.at = reader.cwds = run.cwds or reader.cwds
                self.run(run, reader, files, depth)
            for path in shared:                                    # judged below, with what the containers do
                self.drafts.pop(path, None)
            if away:
                here += self.elsewhere(away, reader, files, depth)
        finally:
            self.reader, self.at = outer if depth else self.reader, at
        if depth == 0:
            self.combinations(command, here)

    def put_by_containers(self, runs, reader):
        """What containers write, fetch or unpack in the folders they share may be run here afterwards. Returns the files whose text is noted."""
        noted = set()
        for run in runs:
            shared = containers.Shared(run.outer, self.ctx.home) if run.remote == "container" and run.outer else None
            if shared and shared.folders:
                view, program = copy.copy(reader), shared.program(run)
                view.cwds = shared.cwds(run.folder, self.ctx.project)
                near = self.like_this(view)
                near.note_download(program, program.name, view, near.downloads)
                near.note_draft(program, program.name, view)
                if program.name == "git" and "clone" in program.words():
                    near.git_clone(program.args[program.words().index("clone") + 1:], view)
                noted |= near.drafts.keys() - self.drafts.keys()
                for name in ("drafts", "downloads", "copies", "cloned", "origins", "fills", "edits"):
                    getattr(self, name).update(getattr(near, name))
                self.unpacks = self.unpacks or near.unpacks
        return noted

    def elsewhere(self, runs, reader, files, depth):
        """What runs in a container or on another machine has other files, and neighbours of its own. What `containers` says counts like
        here, and so does what a container does to the folders it shares. Returns the runs whose output comes back to this machine."""
        there, files, shares = self.like_this(self.reader), dict(files), {}
        there.loaded = list(self.lent)                                         # docker run --env-file .env
        for run in runs:
            before, view = len(there.d.findings), reader
            reader.cwds = run.outer and run.outer.cwds or reader.cwds          # what containers share has names of this machine
            shared = shares[id(run.outer)] = shares.get(id(run.outer)) or containers.Shared(run.outer, self.ctx.home)
            if run.remote == "machine":           # nobody here knows its folders
                view = copy.copy(reader)
                view.cwds = [run.folder or "/" + HOLE]
                there.wrote = {**self.wrote, **self.sent_there(run.outer)}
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
        self.sent_files += there.sent_files
        read_here = {id(x) for r in reader.runs if not r.remote for x in r.feeds()}
        back = [r for r in runs if id(r) in read_here]
        self.secrets_read += there.secrets_read if back else []
        return back

    def like_this(self, reader):
        """Rules for a part of this command that is judged on its own. What the command wrote before is known there."""
        part = type(self)(self.ctx)
        part.command, part.reader, part.nested, part.understood = self.command, reader, self.nested, self.understood
        part.drafts, part.copies, part.downloads, part.only_denials = dict(self.drafts), dict(self.copies), dict(self.downloads), self.only_denials
        part.edits, part.made_from, part.origins, part.cloned = dict(self.edits), dict(self.made_from), dict(self.origins), dict(self.cloned)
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
        kind = detect.find_secret(command)
        if kind:                                     # written out in an address or a header, it leaves with a mere fetch as well
            self.sends += [key[5:] for key in self.d.uses if key.startswith("host:") and key[5:] not in self.sends]
        if len(self.secrets_read) > len(self.lent):                 # `cat .env > x` before the x goes there
            self.sends += self.sent_files
        # user@host is only in the list when the person typed it.
        outside = [h for h in self.sends if h is None or not ("@" in h or match_host(h, self.ctx.policy.network_allow)
                                                             or self.ctx.wanted("host:" + h))]
        what = self.secrets_read[0] if self.secrets_read else "the environment variables" if reads_env else None
        if self.sends and what:
            if outside:
                self.add("deny", "secret-exfil", "This would send %s to %s" % (clean(what, 80), outside[0] or
                                                                              "a destination that is not written out"))
            else:
                used, settle = ("", None) if reads_env or kind else self.one_value(runs)
                self.ask_command("secret-send", "This sends data %s in the same command that reads %s%s" % (
                    "to " + clean(self.sends[0], 60) if settle else "out", clean(what, 80), used), settle=settle)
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

    def one_value(self, runs):
        """(which, what a yes to it settles) when all that may leave are some values of a .env file, and all of it goes to one host: the key in
        the header of a request. The yes is for these values, this file and this host. ("", None) for anything more, such as the file itself."""
        hosts = {h for h in self.sends if h}
        if len(self.lent) != len(self.secrets_read) or len(hosts) != 1 or None in self.sends or "@" in self.sends[0]:
            return "", None
        files, given, taken = {places.ends(p)[-1] for p in self.lent}, set(), set()
        feeds = {id(x) for r in runs if any(h in t for h in hosts for t in r.words()) for x in r.feeds()}
        for run in runs:
            texts = [t for a in run.args + run.reads for t in a.texts] + [run.stdin or ""]
            given |= {name for t in texts for name in SHOWN.findall(t) if any(may_hold(p, name) for p in self.lent)}
            by_name = run.prog not in ("source", ".") and any(os.path.basename(p) in t for p in self.lent for t in texts)
            if by_name or id(run) in feeds and (run.prog not in ON_TEXTS or re.search("env|ENV", " ".join(texts))):
                taken.add(" ".join(texts))
        if HOLE in given or any(HOLE in t for t in taken):
            return "", None
        return " (%s)" % ", ".join(clean(n, 40) for n in sorted(given)[:5]) if given else "", "secret-send " + repr((*hosts, *map(sorted, (files, given, taken))))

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
        other = others_call(run, gateways(self.ctx.home, self.ctx.root, self.ctx.project), cwds) if words and given is None and not depth else None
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
        if prog in ("pwsh", "powershell", "cmd", "osascript") or prog in ("nu", "xonsh", "elvish") and any(a.text[:1] != "-" for a in args):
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
        self.guard_mentions(run, prog, None if depth else self.companion(run, reader))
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
        for target in run.reads + run.others + run.writes + [a for a in args if a.dynamic or prog not in SHELLS]:          # `reader` reads bash -c "…"
            m = re.search(r"/dev/(?:tcp|udp)/([^/\s]+)/", target.text)
            if m:
                self.raw_shell(run, m.group(1), reader)
        self.note_download(run, prog, reader, files)
        self.note_draft(run, prog, reader)

    # Mentions of paths that matter, in any argument of any program.

    def paths_in(self, run, prog, reader, args=None):
        spared = no_files(run)
        # macOS: the empty word in sed -i '' s/a/b/ FILE belongs to -i.
        suffix = next((b for a, b in zip(run.args, run.args[1:]) if prog == "sed" and re.fullmatch(r"-[a-zA-Z]*i", a.text) and not b.text), None)
        ended = False                                # after --, a word that begins with - is no option
        for a in (run.args if args is None else args) + run.reads + run.others:
            dash, ended = a.text.startswith("-") and not ended, ended or a.text == "--"
            if a is suffix or dash and len(a.text) < 3:
                continue
            if id(a) in spared and not (prog == "yq" and any(os.path.isfile(self.absolute(a.text, cwd)) for cwd in reader.cwds if cwd)):      # yq .env shows it
                continue
            for t in a.texts:
                if "://" in t or len(t) > 1000 or "\n" in t:
                    continue
                if prog == "git":
                    t = re.sub(r"^:\([a-z,]*\)", "", t)              # :(icase).env
                pieces = [t.partition("=")[2] if re.match(r"--?[\w-]+=", t) else t.lstrip("@")] + re.split(r"[=@:,]", t)
                if t.startswith("-") and not t.startswith("--"):
                    pieces.append(t[2:].lstrip("@="))
                for piece in dict.fromkeys(pieces):
                    if " " in piece and not piece.startswith(("/", "~", ".")):
                        continue                 # a sentence, such as a commit message
                    if piece.strip(HOLE) and piece not in (".", "..", "-"):
                        for cwd in reader.cwds:
                            yield a, self.absolute(piece, cwd or NOWHERE)

    def companion(self, run, reader):
        """The word that names a program which the plugin brings along for the agent, when this run starts it plainly. The plugin may have a
        hook of its own that asks about such calls. It finds them by that name, so the name stands in the command, and no script starts one."""
        loads = run.env or any(name.startswith("PYTHON") for name in reader.env)          # PYTHONPATH=… puts other code into it
        program = plainly(run)[0] if self.ctx.plugin and run.name == "python" and not loads else None
        if program is None or not self.ctx.companions():
            return None
        leads_to = {p for c in run.cwds or reader.cwds for p in places.ends(os.path.join(c or NOWHERE, program.text))}
        return program if leads_to <= self.ctx.companions() and all(os.path.basename(p) in (self.command or "") for p in leads_to) else None

    def guard_mentions(self, run, prog, companion=None):
        """Any command that names SENTINEL's own files, unless it only reads them, or starts this companion of it."""
        words = positional(run.args, "Cc") if prog == "git" else []
        harmless = prog in READERS or prog in NAMES_ONLY - {"touch", "mkdir", "chmod", "chown", "rmdir"} or (
            bool(words) and words[0].text in GIT_READS)
        folders = run.cwds or (self.reader.cwds if self.reader else [self.ctx.cwd])
        args = run.args
        if prog == "find":                     # its -name and -path are patterns; p_find looks at those
            args = args[:next((n for n, a in enumerate(args) if a.text.startswith(("-", "(", "!"))), len(args))]
        marks, spared = {".sentinel"} | {places.folded(os.path.basename(g)) for g in self.ctx.guard}, no_files(run)
        inside = [f for f in folders if f and self.is_guard(f)]          # after cd .sentinel, policy.toml is enough to name it
        kind, given = told(prog, run.args) if prog in INTERPRETERS else ("file", [Arg(run.path)] if "/" in run.path else [])
        starts = given[:1] if kind == "file" and given and given[0] is not companion else []          # whatever a link to it is called
        for a in [a for a in args if id(a) not in spared and a is not companion] + run.reads + run.others + run.writes + starts:
            text = places.folded(" ".join(a.texts))
            named = a.glob or any(a is s for s in starts) or any(m in text for m in marks)
            for t in a.texts if named or inside else []:
                for piece in {t} | set(re.split(r"[=@:,]", t)):
                    for cwd in folders if named else inside:
                        p = self.absolute(piece, cwd or NOWHERE)
                        if not (self.is_guard(p) and (named or p not in inside and self.has_own(p)) or a.glob and self.pattern_hits_guard(p)):
                            continue
                        if a in run.writes or not harmless or self.in_journal(p, a.glob):
                            self.add("deny", "self-tamper", "This touches SENTINEL's own files. The agent it guards may not "
                                     "change them", fix="Use `sentinel.py status`, `pending` or `report`.")
                            return

    def secret_mentions(self, run, prog, reader):
        args, names, read = run.args, prog in NAMES_ONLY or prog == "rg" and any(a.text == "--files" for a in run.args), None
        names = names and not (prog in READS_NAMES and any(READS_NAMES[prog].fullmatch(a.text) for a in args))
        shown = traced(run, reader)
        if prog in ("sudo", "doas", "xargs", "eval", "parallel") or prog in SHELLS:
            args = told(prog, args)[1][:1] if shown and prog in SHELLS else []          # what matters is only what is fed to it with <
        judged = new_keys(run)                     # by output_option
        if prog in ("ssh", "scp", "sftp"):         # -i KEY uses the key without showing it, and what ssh runs names files of the other machine
            judged = [option_value(run.args, "i", "", "BbcDEeFIJLlmOopQRSWw")] + (over_ssh(run.args) if prog == "ssh" else [])
        if prog == "ssh-add":
            return
        if prog in VI or prog in ("awk", "gawk", "mawk", "expect", "tclsh", "wish", "emacs") or prog in LANGUAGES and any(
                re.search(r"[\s(]", t) for a in run.args for t in a.texts):
            text = " ".join(run.words())             # these can start programs themselves
            if prog.endswith("awk"):
                given = [t.split("=", 1) for a in run.args for t in a.texts if re.match(r"(?:-v|--assign=)?[A-Za-z_]\w*=[^\"\n]*$", t)]
                text = "\n".join(['%s = "%s"' % (name.removeprefix("--assign").removeprefix("-v"), value) for name, value in given] + [
                    a.text for a in list(option_values(run.args, "e", "source")) + positional(run.args, "vFfile", (
                        "assign", "field-separator", "file", "source", "include", "load"))[:pattern_first(run)]])
            self.code(text, language="awk" if prog.endswith("awk") else prog)
        if prog == "git":
            verb = next((w.text for w in positional(run.args, "Cc")), "")
            if verb not in GIT_SHOWS and not (verb in GIT_SHOWS_WITH and any(GIT_SHOWS_WITH[verb].fullmatch(a.text) for a in run.args)):
                args = []                              # but not what it is fed with <
        if prog in ("find", "fd", "fdfind") or prog == "openssl" and args and args[0].text in ("x509", "verify", "crl"):
            return                                 # p_find and p_fd look at their folders; a certificate is there to be shown
        if prog in RECURSIVE:
            flags = "".join(a.text for a in run.args if re.fullmatch(r"-[a-zA-Z.]+|--recursive|--hidden|--no-ignore", a.text))
            if prog in ("ag", "ack") or any(c in flags for c in RECURSIVE[prog]) and not flags.startswith("--no"):
                self.whole_home(searched(run)[pattern_first(run):] or [Arg(".")], reader.cwds)
        own = {t for v in option_values(run.args, "", LOGIN_FILE.get(prog, "")) for t in v.texts}
        letters = ENV_OPTION.get(prog, "") + "f" * (prog == "env-cmd" or any(a.text == "env-cmd" for a in args[:3]))
        loads = {t for v in option_values(run.args, letters, "env-file env-file-if-exists") for t in v.texts} if prog not in SHOWS or prog == "python" and \
            told(prog, run.args)[0] == "module" else {a.text for a in args} if becomes_variables(run, reader) else ()
        if prog in ENV_LOADERS and not loads and (prog != "direnv" or args and args[0].text == "exec"):
            self.loaded += filter(os.path.lexists, [os.path.join(cwd, ".envrc" if prog == "direnv" else ".env") for cwd in reader.cwds if cwd])
        chosen = chooses(run)
        for a, p in self.paths_in(run, prog, reader, args):
            if any(a is x for x in judged) or a.text in own or a.text.startswith("--") and a.text.partition("=")[2] in own:
                continue
            kind = places.secret_kind(p, self.ctx.policy)
            if kind == "file" and not shown and (prog in ("source", ".") or a.text in loads or a.text.startswith("--env-file") and a.text.partition("=")[2] in loads):
                self.secrets_read.append(nice_path(p, self.ctx))        # a program gets its variables; what prints or sends those is asked about
                self.lent.append(p)                  # a key for a service goes out like this: refused if need be, but no attack to learn from
                self.loaded.append(p)
                continue
            if (a.glob or id(a) in chosen) and kind != "store":
                kind = places.glob_may_hit_secret(p, self.ctx.policy) or kind
            if not kind:
                continue
            if kind == "file" and shows_no_value(run, p, a.glob, reader.runs + (self.reader or reader).runs):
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
            if kind == "file" and prog == "grep" and [bool(re.fullmatch(r"\^?\w+=?", w.text)) for w in positional(args, "efABCm")] == [True, False]:
                self.lent.append(p)                  # KEY=… of it

    def lasting_mentions(self, run, prog, reader):
        """A file that runs by itself later, or that holds the agent's settings, named to a program that may change it."""
        if prog in LEAVES_AS_IS or prog == "python" and told(prog, run.args)[0] == "module":
            return
        for _, p in self.paths_in(run, prog, reader, run.args):
            if places.STARTUP.search(p) or places.is_settings(p) and p.endswith(("json", "config")):
                self.write_path(p)


def becomes_variables(run, reader):
    """export $(grep -v '^#' .env | xargs) is another way to write `source .env`. With other options, export prints what it cannot take."""
    return run.prog in ("grep", "cat", "sed") and not traced(run, reader) and any(
        e.prog in ("export", "declare", "typeset") and not any(a.text[:1] in "-+" and a.text not in ("-x", "-g", "-gx", "-xg") for a in e.args)
        and any(r is run for r in e.feeds()) and all(quiet(r) for r in e.feeds()) for e in reader.runs)


def quiet(run):
    """Does this program only hand on what it reads, and print it nowhere else?"""
    if run.writes or run.prog == "xargs" and any(re.match(r"-[a-zA-Z]*[tp]|--(?:verb|inter|show)", a.text) for a in run.args):
        return False
    return run.prog in ("grep", "cat", "xargs", "tr", "echo") or run.prog == "sed" and not actions("\n".join(a.text for a in sed_script(run.args)[0]))


def traced(run, reader):
    """Does the shell show every command with its values here: after `set -x`, or as `bash -x`?"""
    on = False
    for r in [r for r in reader.runs if r.prog == "set"] + [run] * (run.prog in SHELLS):
        for sign in re.findall(r"(?:^| )([-+])(?:\w*[xv]|\w*o (?:xtrace|verbose))", " ".join(r.words())):
            on = sign == "-"
    return on


COUNTS = {"c", "q", "l", "count", "count-matches", "quiet", "silent", "files-with-matches", "files-without-match"}
# With no other options than these, the answer of a program is a number, the name of a file, or a part of each line: letters, letters with a
# value, names, names with a value. Anything else may show more, or take the next option for its value: in `grep --label -c x .env`, -c is a label.
ONLY = {names: (letters, valued, frozenset(longs.split()), frozenset(takes.split())) for names, letters, valued, longs, takes in (
    ("grep", "cqlLEFGPivywxsnHhorRaI", "emABC", "count quiet silent files-with-matches files-without-match extended-regexp fixed-strings basic-regexp "
     "perl-regexp ignore-case invert-match word-regexp line-regexp no-messages line-number with-filename no-filename only-matching recursive "
     "dereference-recursive text", "regexp max-count include exclude exclude-dir context after-context before-context"),
    ("rg", "cqliSswxnNHIoFPuUavL", "egtTm", "count count-matches quiet files-with-matches files-without-match ignore-case smart-case case-sensitive "
     "word-regexp line-regexp fixed-strings hidden no-ignore no-messages invert-match follow with-filename no-filename text no-heading", "regexp glob iglob "
     "type type-not max-count color"),
    ("wc", "lwcmL", "", "lines words bytes chars max-line-length", ""), ("cut", "s", "df", "only-delimited", "delimiter fields"))}


def shows_no_value(run, path, pattern, runs):
    """Which names are in the file, how many lines, or whether one is there: the answer holds no secret. `runs`: everything in the command."""
    if {"GREP_OPTIONS", "RIPGREP_CONFIG_PATH"} & set(run.env):
        return False
    # A file that is missing shows nothing, unless something else in the command makes it first.
    names = only_names(path, pattern) or not pattern and not os.path.lexists(path) and all(r is run or looks(r) or r.prog in NAMES_ONLY for r in runs)
    if run.prog in ("sed", "awk", "gawk", "mawk"):
        return names and re.fullmatch(
            r"(?:-[Er] |-e )*s/=\.\*\$?/[=*<>\w-]*/g? \S+|-F ?= (?:/=/ ?|!/\^#/ ?)?\{ ?print \$1;? ?\} \S+", " ".join(run.words())) is not None
    prog = "grep" if run.prog in ("egrep", "fgrep") else run.prog
    letters, valued, longs, takes = ONLY.get(prog, ("", "", (), ()))
    opts = options(run.args, valued, takes)[0]
    if prog not in ONLY or not all((n in takes if len(n) > 1 else n in valued) if v is not None else n in longs or len(n) == 1 and n in letters for n, v in opts):
        return False
    if prog == "cut":
        return names and {n[0]: v.text for n, v in opts if v is not None} == {"d": "=", "f": "1"}
    return prog == "wc" or any(n in COUNTS or n == "L" and prog == "grep" for n, _ in opts)              # for rg, L is something else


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
    readers, before = [r for r in runs if r.prog != "read" and any(run is x for x in r.feeds())], runs[max(0, runs.index(run) - 1)]
    if before.name in ("python", "virtualenv") and [a.text for a in before.args[-1:]] == [run.path]:
        return False                       # python3 -m venv env: a folder, which the reader takes for a program that python starts
    return not any(r.name in FILTERS for r in readers) and (bool(readers) or not run.sub and not any(any(run is x for x in r.feeds()) for r in runs))


def lists_variables(run):
    """Does this print every variable with its value? With a name, or with other options, these programs print something else."""
    opts, words = options(run.args, "uC", ("unset", "chdir"))
    names = {n for n, _ in opts}
    if run.prog == "env":                  # env with a program after it was read as that program
        return not names & {"i", "ignore-environment", "help", "version"}
    if run.prog in JQ:
        return any(all_of_jq(t) for a in jq_program(run) for t in a.texts)
    if run.prog.endswith("awk"):
        return ALL_OF_AWK.search("\n".join(run.words())) is not None
    if run.prog == "ps":
        given = options(run.args, *PS_VALUES)
        return "E" in {n for n, _ in given[0]} or any(re.fullmatch("[A-Za-z]*e[A-Za-z]*", w.text) for w in given[1])
    if run.prog in ALL_BY_NAME:
        return ALL_BY_NAME[run.prog].fullmatch(" ".join(run.words())) is not None
    return run.prog in ALL_VARIABLES and not words and names <= ALL_VARIABLES[run.prog]


def all_of_jq(code):
    """Does this program of jq use env or $ENV as a whole? Not as a field, a key or a text, nor to get one variable out of it."""
    around, last, k = [], "", 0                   # the brackets around this place, with " for a text; what stands before it
    while k < len(code):
        c, m = code[k], None
        if around[-1:] == ['"']:
            if c == "\\":
                around += ["("] * (code[k + 1:k + 2] == "(")
                k += 1
            elif c == '"':
                around.pop()
        elif c == "#":
            k = code.find("\n", k) if "\n" in code[k:] else len(code)
        elif c in '"([{':
            around.append(c)
        elif c in ")]}":
            around = around[:-1]
        else:
            m = JQ_WORD.match(code, k)
        if m:
            key = around[-1:] == ["{"] and last in ("{", ",") and m.group() == "env"
            if m.group() in ("env", "$ENV") and not key and code[k - 1:k] != "." and not JQ_PART.match(code, m.end()):
                return True
            k = m.end() - 1
        last = last if c.isspace() else c
        k += 1
    return False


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
        complete = not before.startswith("-") or "=" in before or before.startswith("--no-") or before.strip("-") in SWITCHES | OWN_SWITCHES.get(run.prog, set())
        if word in own and after != "false" and complete:
            tries = True
        elif re.match(r"--(?:no-)?dry-?run", word):       # --dry-run=false, --no-dry-run
            return False
    return tries

