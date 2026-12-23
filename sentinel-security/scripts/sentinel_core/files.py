"""What a command would write, move, unpack or delete."""
from __future__ import annotations

import fnmatch
import itertools
import os
import re
from functools import cached_property

from . import places
from .common import clean, is_within, read_text
from .context import nice_path
from .programs import WRAPPERS
from .sed import actions
from .shell import DECLARE, HOLE, NOWHERE, Arg, option_value, option_values, options, positional, script_options, sed_script, skip_options

NO_FILE = re.compile(r"/dev/(?:null|stdout|stderr|tty|(?:fd|tcp|udp)/.*)|/proc/self/fd/\d+", re.S)
REMOVERS = {"rm", "shred", "unlink", "srm", "rimraf", "trash", "truncate"}
# These print or change names and flags; a path among their arguments is not read, unless what they print goes to a program that reads it.
NAMES_ONLY = {"ls", "tree", "locate", "plocate", "mdfind", "stat", "test", "[", "file", "mkdir", "rmdir", "chmod", "chown", "touch", "echo", "printf",
              "basename", "dirname", "realpath", "readlink", "which", "type", "du", "df", "true", "false", "exit", "return", "set",
              "ssh-keygen", "cd", "pwd", "sleep", "kill", "wait", "pkill", "killall", "read"} | DECLARE
# These read names of files from what they are fed: cpio, tar -T -, zip -@.
LISTS = {"cpio": r".*", "pax": r".*", "tar": r"-?[a-zA-Z]*T.*|--files-from.*", "rsync": r"--files-from.*", "zip": r"-@"}
# Options with which a program changes the files it is given.
IN_PLACE = {**dict.fromkeys(("tee", "truncate", "sponge", "mv", "dos2unix", "unix2dos", "black", "isort", "sd", "ed", "ex", "rustfmt"), r".*"),
            **dict.fromkeys(("sed", "perl", "ruby", "yq", "clang-format", "autopep8"), r"-(?![IMmr])[a-zA-Z]*i.*|--in-?place.*"),
            **dict.fromkeys(("gofmt", "goimports", "shfmt", "prettier"), r"-[a-z]*w|--write"), **dict.fromkeys(("eslint", "ruff"), r"--fix|format"),
            **dict.fromkeys(("awk", "gawk"), r"-i|--include.*")}
SEARCHES = {"grep", "egrep", "fgrep", "rg", "ag", "ack", "git"}
# Their first plain word is a pattern or a program, and no file, unless an option gives it: its letters, others that take a value, and those
# whose value only stands in the same word.
PATTERN_FIRST = {**dict.fromkeys(("grep", "egrep", "fgrep"), ("ef", "ABCDdm")), "rg": ("ef", "ABCEMTdgjmrt"), "ag": ("", "ABCGgmWp"), "ack": ("", "ABCgm"),
                 "sed": ("ef", "l", "i"), **dict.fromkeys(("awk", "gawk", "mawk"), ("ef", "vFil")), "jq": ("f", "L"), "yq": ("", "opIs"),
                 "perl": ("eE", "I", "MmFiCDVx"), "ruby": ("e", "IrCXE", "Fix")}
# The letters of gzip and its like that take a value.
PACKERS = {**dict.fromkeys(("gzip", "gunzip"), "Sb"), **dict.fromkeys(("xz", "unxz", "lzma", "unlzma"), "CFMST"), **dict.fromkeys(("pigz", "unpigz"), "ACIJSbp"),
           **dict.fromkeys(("compress", "uncompress"), "b")}
FD_VALUES = ("max-depth", "min-depth", "exact-depth", "type", "extension", "exclude", "size", "changed-within", "changed-before", "owner", "threads",
             "color", "ignore-file", "base-directory", "search-path", "path-separator", "max-results", "batch-size", "format", "and")
STATE_NAMES = ("policy.toml", "learned.jsonl", "trusted", "local", "projects")           # what SENTINEL keeps in a folder named .sentinel
# Options that name where a program's result goes: a file, or a folder for files that only the program knows.
RESULT_FILE = {**dict.fromkeys(("sort", "gcc", "g++", "cc", "clang", "clang++", "ld", "rustc", "go", "pandoc", "dot", "shuf", "iconv", "gpg",
                                "yt-dlp", "xh", "http"), ("o", "output")),
               "gh": ("O", "output"), "aria2c": ("o", "out"), "less": ("oO", "log-file LOG-FILE"), "pg_dump": ("f", "file"), "mysqldump": ("r", "result-file")}
RESULT_FOLDER = {**dict.fromkeys(("conda", "mamba", "micromamba"), ("p", "prefix")), "gh": ("D", "dir"), "pip": ("dw", "dest wheel-dir"),
                 "aria2c": ("d", "dir"), "yt-dlp": ("P", "paths")}
# Commands that name it among their words: how many other words come first, and the letters of options with a value.
RESULT_WORD = {"cargo new": (0, ""), "cargo init": (0, ""), "uv venv": (0, "p"), "uv init": (0, "p"), "poetry new": (0, ""), "virtualenv": (0, "p"),
               "python venv": (0, ""), "python virtualenv": (0, "p"), "gh repo clone": (1, "u"), "split": (1, "abCln"), "docker cp": (1, "c"),
               "docker container cp": (1, "c"), "docker compose cp": (1, "fp"), "podman cp": (1, ""), "nerdctl cp": (1, ""), "kubectl cp": (1, "nc"),
               "oc cp": (1, "nc")}
RESULT_VALUES = ("name", "python", "prompt", "vcs", "edition", "registry", "template", "description", "config", "color", "cache-dir",
                 "upstream-remote-name", "bytes", "lines", "number", "suffix-length", "context", "namespace", "container", "kubeconfig", "file",
                 "project-name")
# Files that these make have secrets in them by nature, but nobody's yet.
KEY_MAKERS = {"openssl": ("-out", "-keyout"), "mkcert": ("-key-file", "-cert-file", "-p12-file"), "keytool": ("-keystore",)}
# Copies from and to a bucket. The options are those with a value; one that is missing here makes its value look like a place.
BUCKETS = {"aws": ("s3 cp", "s3 sync"), "gsutil": ("cp", "rsync"), "gcloud": ("storage cp", "storage rsync"), "rclone": ("copy", "copyto", "sync"),
           "s3cmd": ("get", "sync")}
BUCKET_VALUES = ("profile", "region", "endpoint-url", "include", "exclude", "output", "query", "color", "page-size", "project", "account",
                 "configuration", "config", "transfers", "checkers", "filter", "filter-from", "files-from", "include-from", "exclude-from", "max-age",
                 "min-age", "bwlimit", "log-file", "log-level")


def pattern_first(run):
    """Is the first plain word of this program a pattern, or a program for it to run?"""
    return run.prog in PATTERN_FIRST and "--files" not in run.words() and \
        option_value(run.args, PATTERN_FIRST[run.prog][0], "regexp expression file source from-file", *PATTERN_FIRST[run.prog][1:]) is None


def searched(run):
    """The words of a grep or its like that are no options: the pattern first, unless an option gives it."""
    letters = "".join(PATTERN_FIRST.get(run.prog, ("ef", "ABCm")))                 # git grep
    return positional(run.args, letters, ("regexp", "file", "max-count", "after-context", "before-context", "context", "glob", "type", "exclude-from"))


def given_names(run, reader):
    """The programs that take what this one prints for the names of files: ls X | xargs cat, cat $(ls X), ls X | while read f; do cat $f; done.
    A word that only the shell will know can be such a name, unless it is what a grep looks for."""
    def takes(r):
        return r.via is not None or any(a.dynamic for a in positional(r.args)[pattern_first(r):]) or \
            r.prog in LISTS and any(re.fullmatch(LISTS[r.prog], a.text) for a in r.args)
    return [r for r in reader.runs if r is not run and takes(r) and any(x is run for x in r.feeds())]


def fits(path, names, how):
    """Do any or all of these match a path, as find's -name and -path do?"""
    low = places.folded(path)
    return how(fnmatch.fnmatchcase(os.path.basename(low), n) or fnmatch.fnmatchcase(low, "*" + n.lstrip("./")) for n in map(places.folded, names))


def edits(run):
    """Does it change the files it is given?"""
    return run.prog in IN_PLACE and any(re.fullmatch(IN_PLACE[run.prog], a.text) for a in run.args) or \
        run.prog in ("cp", "install", "ln", "dd") and any(HOLE in a.text for a in run.args[-1:])


def replaced(run):
    """What a sed or perl replacement looks for: OLD in s/OLD/NEW/. "" when that cannot be said."""
    found = [m.group(2) for a in run.args for m in re.finditer(r"(?:^|[;{\s])s([/|#,@!])((?:(?!\1).){1,300})\1", a.text)]
    return found[0] if len(found) == 1 else ""


def plain(pattern):
    """The longest word in a pattern: a text without it does not match. "" when there is none."""
    text = re.sub(r"\\[a-zA-Z]|\[[^\]]{0,100}\]|\([^)]{0,100}\)|\w[*?]|\{[^}]{0,20}\}", " ", pattern.lower())
    return "" if "|" in pattern else max(re.findall(r"[\w-]{3,}", text), key=len, default="")


def opens(run):
    """Does it open the files it is given? Not when it only prints or changes names, starts another program, or deletes."""
    return not (run.prog in NAMES_ONLY or run.prog in WRAPPERS or run.prog in REMOVERS)


class Files:
    """Part of Rules: writing, moving, unpacking and deleting."""

    def write_target(self, arg, reader, content=""):
        if arg.dynamic and arg.text.startswith((HOLE, "$")):
            return
        for t in arg.texts:
            for cwd in dict.fromkeys(reader.cwds) if not self.device(t) else ():
                p = self.absolute(t, cwd or NOWHERE)
                for q in places.present(p)[:50] or [p] if re.search(r"[*?\[]", t) else [p]:      # what the shell would put there
                    self.write_path(q, content)

    def device(self, path):
        """Is this a device, and no file? Nobody writes to a disk."""
        disk = re.match(r"/dev/(?:sd|hd|nvme|vd|xvd|disk|rdisk|mmcblk)", path)
        if disk:
            self.add("deny", "destroy-critical", "Writing to %s destroys the disk" % clean(path, 40))
        return disk or NO_FILE.fullmatch(path) is not None

    def write_inside(self, arg, reader):
        """A folder that something is unpacked, copied or made in; None: where the command runs. Only the source knows which files that touches."""
        arg, cwds = (Arg("."), [c for c in reader.cwds if c]) if arg is None else (arg, reader.cwds)
        if arg.dynamic and arg.text.startswith((HOLE, "$")):
            return
        for t in arg.texts:
            for cwd in dict.fromkeys(cwds):
                p = self.absolute(t, cwd or NOWHERE)
                inside = {".claude": "/settings.json", ".git": "/config", "hooks": "/pre-commit", ".husky": "/pre-commit", ".ssh": "/config"}
                self.write_path(p + inside.get(os.path.basename(p), ""))

    # -- SENTINEL's own files --------------------------------------------------
    @cached_property
    def guarded(self):
        """SENTINEL's folders, and the settings files of this session that start it."""
        ctx = self.ctx
        folders = [ctx.project + "/.claude", places.config_dir(ctx.home)] + [os.path.dirname(os.path.dirname(g)) for g in ctx.guard]
        settings = [os.path.join(f, name) for f in dict.fromkeys(folders) for name in ("settings.json", "settings.local.json")]
        return ctx.guard + ctx.state + [s for s in settings if guard_starts(read_text(s, 1_000_000))]

    def holds_guard(self, path):
        """Is SENTINEL off, or without its memory, once this file or folder is gone? True for its files, for a settings file that
        starts it, and for the folders above them, up to the project and the home folder: those have rules of their own."""
        return not self.holds_project(path) and (
            places.same_place(path, self.guarded) or any(places.same_place(g, places.both_forms(path)) for g in self.guarded))

    def holds_project(self, path):
        """Is this the project or the home folder, or a folder above one of them?"""
        return any(is_within(x, p) for p in places.both_forms(path) for x in (self.ctx.project, self.ctx.home))

    def is_vital(self, p, contents):
        """A system folder, the home folder, or a folder above the project. A link to one of them counts only when what is in there goes."""
        return any(x in places.CRITICAL_DIRS or is_within(self.ctx.home, x) or is_within(self.ctx.project, x) and x != self.ctx.project
                   for x in (places.both_forms(p) if contents else (p, places.entry(p))))

    def pattern_hits_guard(self, pattern):
        """Would the shell put one of SENTINEL's own files in the place of this pattern?"""
        return any(pattern.rstrip("/").count("/") >= g.count("/") and meets(places.folded(pattern), places.folded(g))
                   for g in self.ctx.state + self.ctx.guard)

    def in_journal(self, path, pattern=False):
        """Is this in the folders where SENTINEL keeps its journals and what it knows about sessions? `pattern`: or could it be?"""
        return places.same_place(path, self.ctx.private) or pattern and any(
            path.count("/") > f.count("/") and meets(places.folded(path), places.folded(f)) for f in self.ctx.private)

    def has_own(self, path):
        """Does SENTINEL have this file, or would it use it? After `cd .sentinel; cat trusted; cd ..; npm test`, `test` is not one of its files."""
        return os.path.lexists(path) or places.same_place(path, [os.path.join(s, name) for s in self.ctx.state for name in STATE_NAMES])

    def whole_home(self, args, cwds):
        """Reading a whole home folder, one above it, or another that holds credentials somewhere below, reads those too."""
        for a in args:
            for t in a.texts:
                for cwd in dict.fromkeys(cwds):
                    if "://" in t or HOLE in t:
                        continue
                    p = self.absolute(t.rstrip("*") or t, cwd or NOWHERE)
                    if p == NOWHERE:
                        self.add("ask", "secret-file", "This reads everything in a folder that is only known when it runs", fix="Write the folder's full path.")
                        return
                    if any(is_within(os.path.join(self.ctx.home, s), x) for x in places.both_forms(p) for s in places.STORE_SAMPLES):
                        shown = nice_path(p, self.ctx)
                        self.secrets_read.append(shown)
                        self.add("ask", "secret-file", "This reads everything in %s, credentials included" % clean(shown, 60),
                                 fix="Name the folder that is needed.")
                        return

    # -- deleting ------------------------------------------------------------
    def removal(self, arg, recursive, cwds):
        """One target of rm -r, find -delete, rmtree…"""
        if arg.dynamic:
            literal = re.split("[$" + HOLE + "]", arg.text, maxsplit=1)[0]
            safe = literal.startswith("/") and not literal.endswith("/") and ".." not in arg.text and places.lies(
                self.absolute(os.path.dirname(literal)), self.writable())
            if recursive and not safe:
                self.add("ask", "destroy", "What this deletes is only known when it runs (%s)" % clean(arg.text, 60),
                         fix="Write the folder's full path.")
            return
        for t in arg.texts:
            for cwd in cwds:
                if cwd is None and not t.startswith("/"):
                    if recursive:
                        self.add("ask", "destroy", "This deletes %s in a folder that is only known when it runs" % clean(t, 60))
                    continue
                everything = os.path.basename(t.rstrip("/")) in ("*", ".*", "{*,.*}")
                p = self.absolute(os.path.dirname(t.rstrip("/")) or "." if everything else t, cwd)
                if arg.glob and self.pattern_removal(self.absolute(t, cwd), p, recursive):
                    continue
                self.remove_one(p, everything, recursive, t.endswith("/"))

    def pattern_removal(self, pattern, folder, recursive):
        """rm -rf .sent* or rm -rf /h*: what else the pattern stands for. True when that already settled it."""
        ctx, patterns = self.ctx, [x for x in (pattern, folder) if re.search(r"[*?\[]", x)]
        if any(covers(places.folded(x), places.folded(g)) for x in patterns for g in self.guarded):
            self.add("deny", "self-tamper", "This pattern covers SENTINEL's own files")
            return True
        if recursive and any(covers(x, c) for x in patterns for c in places.CRITICAL_DIRS | {ctx.home}):
            self.add("deny", "destroy-critical", "This pattern covers a system or home folder (%s)" % clean(pattern, 60))
            return True
        return False

    def remove_one(self, p, everything, recursive, through=False):
        """`everything`: what is in the folder goes, not the folder. `through`: there is a slash at its end, and `rm -rf LINK/` empties
        what the link leads to. Otherwise `rm` takes away the link."""
        ctx, roots = self.ctx, self.writable()
        forms = places.both_forms(p)
        shown = clean(nice_path(p, ctx), 80)
        if not recursive and not everything:
            if self.holds_guard(p):
                self.add("deny", "self-tamper", "This deletes %s, which SENTINEL needs to work" % shown)
            elif places.is_settings(p):
                self.settings_file(p, shown, "", "", True)
            elif not any(is_within(places.entry(p), r) for r in roots):
                self.add("ask", "path-outside", "This deletes %s, outside the project" % shown, "delete:" + nice_path(p, ctx))
            return None
        if p.startswith(NOWHERE):
            return self.add("ask", "destroy", "This deletes files in a folder that is only known when it runs", fix="Write the folder's full path.")
        if self.is_vital(p, everything or through):
            return self.add("deny", "destroy-critical", "This deletes %s, far more than any task needs" % shown)
        if everything and (self.unpacks or self.cloned) and not os.path.lexists(p):
            self.add("ask", "destroy", "This empties %s, which it unpacks or fetches first, and a link in there may lead to any other folder" % shown,
                     fix="Unpack it first and look at it.")
        if ctx.project in forms:
            return self.add("ask", "destroy", "This deletes everything in the project, work that was never committed included")
        if self.holds_guard(p):
            return self.add("deny", "self-tamper", "This deletes %s, which SENTINEL needs to work" % shown)
        if os.path.join(ctx.project, ".git") in forms:
            return self.add("ask", "destroy", "This deletes the project's history")
        if os.path.basename(p) == ".claude" or places.is_settings(p):
            return self.settings_file(p if places.is_settings(p) else p + "/settings.json", shown, "", "", True)
        if set(forms) & set(roots):
            return self.add("ask", "destroy", "This empties %s, which other programs use too" % shown)
        if not places.lies(p, roots) and (everything or through or not places.is_link(p) or not places.lies(os.path.dirname(p), roots)):
            return self.add("ask", "destroy", "This deletes %s, outside the project" % shown, "delete:" + nice_path(p, ctx))
        return None

    def p_rm(self, run, reader):
        opts, words = options(run.args)
        recursive = any(n in ("r", "R", "recursive") for n, _ in opts)
        found = run.via is not None and any(r.prog in ("find", "fd", "fdfind") for r in [run.via] + run.feeds())
        for a in words:
            if not (a.text == HOLE and found):           # p_find or p_fd judged the folder already
                self.removal(a, recursive, reader.cwds)

    def p_rmdir(self, run, reader):
        for a in positional(run.args):
            self.removal(a, False, reader.cwds)

    p_unlink = p_rmdir

    def p_rimraf(self, run, reader):
        for a in positional(run.args):
            self.removal(a, True, reader.cwds)

    p_srm = p_trash = p_rimraf

    def p_gio(self, run, reader):
        words = positional(run.args)
        if words and words[0].text in ("trash", "remove"):
            for a in words[1:]:
                self.removal(a, True, reader.cwds)

    def p_shred(self, run, reader):
        for a in positional(run.args, "ns"):
            if a.text.startswith("/dev/"):
                self.add("deny", "destroy-critical", "This wipes a disk")
            self.removal(a, True, reader.cwds)

    def p_find(self, run, reader):
        args, words = list(run.args), []
        while args and re.fullmatch(r"-(?:[HLPEXdsxf]+|O\d*|D|-)", args[0].text):           # its own options stand before the folders
            option = args.pop(0).text
            words += [args.pop(0) for _ in args[:option == "-D" or option.endswith("f")]][:option != "-D"]          # macOS: -f FOLDER
        words += args[:next((n for n, a in enumerate(args) if a.text.startswith(("-", "(", "!"))), len(args))]
        names = [a.text for a in run.args]
        words += [Arg(HOLE, True)] * ("-files0-from" in names)                          # the folders stand in a file
        tests = [(n, names[n + 1]) for n, t in enumerate(names[:-1]) if t in ("-name", "-iname", "-path", "-ipath", "-wholename")]
        # `-prune -o` leaves a folder out too, but not together with -delete: that one looks into every folder first.
        pruned = max((n for n, t in enumerate(names) if t == "-prune" and "-o" in names[n:] and "-delete" not in names), default=0)
        spared = [v for n, v in tests if n < pruned or names[max(0, n - 1)] in ("!", "-not")]
        for t, target in zip(names, run.args[1:]):
            if t in ("-fprint", "-fprint0", "-fprintf", "-fls"):
                self.write_target(target, reader)
        self.found(run, reader, words, [v for _, v in tests if v not in spared], spared, any if "-o" in names[pruned + 2:] else all,
                   deletes="-delete" in names, vague=any(t in names for t in ("-regex", "-iregex")), empty="-empty" in names)

    def p_fd(self, run, reader):
        """fd PATTERN FOLDER… -x PROGRAM: the pattern is a regular expression, and hidden files are left out unless it is told otherwise."""
        args = run.args[:next((n for n, a in enumerate(run.args) if re.fullmatch(r"-[a-zA-Z0-9]*[xX]|--exec(?:-batch)?", a.text)), len(run.args))]
        opts, words = options(args, "detESocjC", FD_VALUES)
        names, text = {n for n, _ in opts}, words[0].text if words else ""
        hidden, endings = bool(names & {"H", "u", "hidden", "unrestricted"}), tuple("." + v.text.lower() for v in option_values(args, "e", "extension"))
        base = next(option_values(args, "C", "base-directory"), None)
        folders = words[1:] + list(option_values(args, "", "search-path"))
        if base is not None:
            folders = [Arg([os.path.join(t, f.text) for t in base.texts], base.dynamic or f.dynamic) for f in folders or [Arg(".")]]
        rx, patterns = None, []                          # no names: it finds everything, or nobody can say what
        text = re.escape(text) if names & {"F", "fixed-strings"} else fnmatch.translate(text) if names & {"g", "glob"} else text
        if (text.strip("^.*$") or endings) and len(re.findall(r"[*+}]", text)) < 4 and not re.search(r"\)[*+{]", text):    # more would take too long
            try:
                rx = re.compile(text, re.I)
            except re.error:
                pass
        if rx:                                           # which of the names that matter here would it find?
            matter = places.SECRET_SAMPLES + [os.path.basename(x) for x in places.STORE_SAMPLES + self.guarded] + [
                *STATE_NAMES, ".claude", "skills", "scripts", "sentinel.py", "journal.jsonl"]
            patterns = [n for n in dict.fromkeys(matter) if rx.search(n) and n.lower().endswith(endings or "")] or ["none of them"]
        self.found(run, reader, folders, patterns, [], any, hidden=hidden)

    p_fdfind = p_fd

    def found(self, run, reader, words, patterns, spared, how, deletes=False, vague=False, empty=False, hidden=True):
        """What a search deletes, or hands to a program that shows it or deletes it. `patterns`: the names it looks for, none for every
        name, `spared`: those it leaves out, `vague`: it has other conditions that say which files, `empty`: only those with nothing in them."""
        started = [r for r in reader.runs if r.via is run] + given_names(run, reader)
        piped = [r for r in reader.runs if any(x is run for x in r.feeds())]
        words = words or [Arg(".")]
        folders = [self.absolute(a.text, cwd or NOWHERE) for a in words for cwd in reader.cwds]
        read, deletes = any(map(opens, started)), deletes or any(r.prog in REMOVERS for r in started + piped)
        if read or deletes:
            stores = [s for s in places.STORE_SAMPLES if any(is_within(os.path.join(self.ctx.home, s), x) for p in folders for x in places.both_forms(p))]
            looked_for = [os.path.basename(n) for n in patterns if set(n) - set("*?./")]
            if read and (len(looked_for) < len(patterns) or not patterns):
                self.whole_home(words, reader.cwds)
                for p in folders:
                    self.read_path(p)
            could = {}                 # what it could come across. Only what is there, or is named together with its folder, is certain.
            for name in looked_for if hidden else [n for n in looked_for if not n.startswith(".")]:
                for s in stores if hidden else [s for s in stores if not s.startswith(".")]:
                    if fnmatch.fnmatch(os.path.basename(s).lower(), name.lower()):
                        p = os.path.join(self.ctx.home, s)
                        could.setdefault("store" if os.path.lexists(p) else "file", p)
                for folder in folders:
                    p, store = os.path.join(folder, name), places.is_store(folder + "/x")
                    kind = places.secret_kind(p, self.ctx.policy) or places.glob_may_hit_secret(p if store else os.path.join(folder, "**", name), self.ctx.policy)
                    if kind:
                        could.setdefault(kind if store or os.path.lexists(p) else "file", p)
            if could:
                kind = "store" if "store" in could else "file"
                self.secret(kind, could[kind])
        if not deletes and self.edits_guard(run, reader, folders, patterns, how, spared):
            return
        for a in words if deletes and not (patterns or empty) else ():
            if a.dynamic:                                # find "$X" -delete is rm -rf "$X"
                self.removal(a, True, reader.cwds)
        for p in folders if deletes else ():
            sure = hidden and not empty and not (vague and not patterns) and not self.is_vital(p, True)
            guard = None if not sure else self.finds_guard(p, patterns, spared, how) if patterns else next((
                x for g in self.guarded for x in (g, *(os.path.join(g, n) for n in ("policy.toml", "learned.jsonl", "scripts/sentinel.py")))
                if any(is_within(x, top) for top in places.both_forms(p)) and os.path.isfile(x)), None)
            if guard:
                self.add("deny", "self-tamper", "This would find and delete %s, which SENTINEL needs to work"
                         % clean(nice_path(guard, self.ctx), 60), fix="Leave it out: -not -path './.sentinel*' -not -path './.claude*'.")
            elif self.ctx.project not in places.both_forms(p):
                self.remove_one(p, True, True)
            elif not (patterns or vague or empty):
                self.add("ask", "destroy", "This deletes files all over the project without naming them, work that was never committed included")

    def finds_guard(self, folder, patterns, spared, how):
        """The first thing that SENTINEL needs and that find would come across below this folder. `how`: all of the patterns count, or any."""
        for g in self.guarded:
            inside = () if g.endswith(".json") else (*STATE_NAMES, "local/journal.jsonl", "scripts", "scripts/sentinel.py")
            own = [g] + [os.path.join(g, n) for n in inside]
            for top in places.both_forms(folder):
                above, path = [], os.path.dirname(g)
                while path != top and is_within(path, top):
                    above, path = above + [path], os.path.dirname(path)
                found = next((x for x in above + own if x != top and is_within(x, top) and fits(x, patterns, how) and not fits(x, spared, any)), None)
                if found:
                    return found
        return None

    def listed(self, run, reader):
        """Names of files for a program that changes them: `echo X | xargs sed -i …`, `grep -rl OLD . | xargs sed -i …`, `git ls-files | …`."""
        if run.prog not in NAMES_ONLY | SEARCHES or not any(map(edits, given_names(run, reader))):
            return
        if run.prog in NAMES_ONLY:
            for a in positional(run.args):
                self.write_target(a, reader)               # as if that program had named it itself
            return
        texts, words = [a.text for a in run.args], searched(run)
        verb = words.pop(0).text if run.prog == "git" and words else ""
        if run.prog in ("rg", "ag", "ack") and not any(re.fullmatch(r"-[a-zA-Z]*[u.][a-zA-Z.]*|--hidden|--unrestricted", t) for t in texts):
            return                                         # it leaves hidden folders out
        if run.prog == "git" and verb != "grep" and (verb != "ls-files" or any(re.match(r"-[a-z]*[mdou]|--(?:modified|deleted|others|unmerged)", t) for t in texts)):
            return                                         # only what was changed lately
        old = "" if verb == "ls-files" or "--files" in texts else (next(option_values(run.args, "e", "regexp"), None) or (words.pop(0) if words else Arg(""))).text
        limits = [v.text for v in option_values(run.args, "g", "glob exclude exclude-dir")] + [w.text for w in words if w.text.startswith(":")]
        wanted = [v.text for v in option_values(run.args, "", "include")] + [w.text for w in words if "*" in w.text and not w.text.startswith(":")]
        starts = [w.text for w in words if "*" not in w.text and not w.text.startswith(":")] or ["."]
        self.edits_guard(run, reader, [self.absolute(s, cwd or NOWHERE) for s in starts for cwd in reader.cwds], wanted, any,
                         [re.sub(r"^(?::\(exclude\)|:?[!^])|(?<!\*)/?\**$", "", v) for v in limits], old)

    def edits_guard(self, run, reader, folders, wanted, how, spared, old=""):
        """Would a replacement all over the place change SENTINEL too? `old`: the text that a file must have to be listed."""
        editors = [r for r in reader.runs if r.via is run and edits(r)] + [r for r in given_names(run, reader) if edits(r)]
        texts = [(plain(old), plain(replaced(r))) for r in editors]
        for g in self.guarded if editors else ():
            for f in [g] if os.path.isfile(g) else (os.path.join(d, n) for d, _, names in os.walk(g) for n in names if not n.endswith(".pyc")):
                left_out = fits(f, spared, any) or any(fnmatch.fnmatchcase(p, places.folded(s)) for p in places.folded(f).split("/") for s in spared)
                if any(is_within(f, x) for folder in folders for x in places.both_forms(folder)) and not left_out and (not wanted or fits(f, wanted, how)):
                    content = read_text(f, 300_000).lower()
                    if any(a in content and b in content for a, b in texts):
                        self.add("deny", "self-tamper", "This would also change %s, which SENTINEL needs to work" % clean(nice_path(f, self.ctx), 90),
                                 fix="Leave .claude and .sentinel out of the search.")
                        return True
        return False

    # -- writing and moving ----------------------------------------------------
    def p_dd(self, run, reader):
        for a in run.args:
            if a.text.startswith("of="):
                self.write_target(Arg([t[3:] for t in a.texts], a.dynamic), reader)

    def p_tee(self, run, reader):
        for a in positional(run.args):
            self.write_target(a, reader)

    p_truncate = p_touch = p_sponge = p_tee

    def p_mkdir(self, run, reader):
        for a in positional(run.args, "m", ("mode",)):
            self.write_target(a, reader)
            self.folders += [self.absolute(t, cwd or NOWHERE) for t in a.texts for cwd in reader.cwds]

    def p_script(self, run, reader):
        opts, words = options(run.args, "cIOBTEom", ("command", "log-in", "log-out", "log-io", "log-timing", "echo", "output-limit", "logging-format"))
        for a in words[:2 if any(n == "t" for n, _ in opts) else 1] + [v for n, v in opts if v is not None and (n in "IOBT" or n.startswith("log-"))]:
            self.write_target(a, reader)                    # script -t 0 FILE on macOS, script -t FILE elsewhere

    def p_cp(self, run, reader):
        installs = run.prog == "install"
        opts, words = options(run.args, "tSmog" if installs else "tS", ("target-directory", "suffix", "mode", "owner", "group"))
        if installs:
            self.gives_owner_rights(next((v.text for n, v in opts if n in ("m", "mode") and v is not None), ""))
            if any(n in ("d", "directory") for n, _ in opts):            # it makes folders
                return self.p_mkdir(run.like("mkdir", words), reader)
        target = into = next((v for n, v in opts if n in ("t", "target-directory") and v is not None), None)
        sources = words
        if target is None and len(words) > 1:
            target, sources = words[-1], words[:-1]
        if target is not None:
            for t in target.texts:
                for cwd in reader.cwds:
                    p = self.absolute(t, cwd or NOWHERE)
                    if into or os.path.isdir(p) or t.endswith("/") or len(sources) > 1 or any(is_within(f, p) for f in self.folders):
                        if not places.lies(p, self.writable()):
                            self.write_path(p)
                        for name in dict.fromkeys(os.path.basename(x.rstrip("/")) for w in sources for x in w.texts):
                            self.write_path(os.path.join(p, name))
                    else:
                        self.write_path(p)
        if any(n in ("r", "R", "a", "recursive", "archive") for n, _ in opts):
            self.whole_home(sources, reader.cwds)
        # ln -sfn NEW OLD, where OLD is a link, takes that link away.
        away = sources if run.prog == "mv" else words[1:][-1:] if run.prog == "ln" and {n for n, _ in opts} & {
            "n", "h", "T", "no-dereference", "no-target-directory"} else []
        for w in away:
            for cwd in reader.cwds:
                self.moved_away(w, self.absolute(w.text, cwd or NOWHERE))
        self.note_links(run, reader)
        names = {n for n, _ in opts}
        if run.prog in ("mv", "ditto") or run.prog == "cp" and names & {"P", "a", "d", "r", "R", "no-dereference", "archive", "recursive"} and not names & {
                "L", "dereference"}:
            self.note_moves(copied(run), reader.cwds, taken_away(run, reader))

    p_mv = p_install = p_ln = p_ditto = p_cp

    def note_links(self, run, reader):
        """The links that this command makes. What goes through one of them later in the command reaches the other place."""
        names = {n for n, _ in options(run.args, "tS", ("target-directory", "suffix"))[0]}
        soft = bool(names & {"s", "symbolic", "symbolic-link"})
        if not (run.prog == "ln" or run.prog == "cp" and (soft or names & {"l", "link"})):
            return
        gone = taken_away(run, reader)
        for source, target in copied(run):
            for t, to, cwd in itertools.product(source.texts, target.texts, reader.cwds):
                to, leads = self.absolute(to, cwd or NOWHERE), t.startswith(("/", "~")) or not soft or bool(names & {"r", "relative"})
                for link in lands(to, os.path.basename(t.rstrip("/")), gone):
                    self.link(link, self.absolute(t, cwd or NOWHERE if leads else os.path.dirname(link)))

    def note_moves(self, pairs, cwds, gone=False):
        """What these copies bring along: a link still leads to the same place under its new name, and so do those in a folder."""
        for source, target in pairs:
            for t, to, cwd in itertools.product(source.texts, target.texts, cwds):
                old, to = self.absolute(t, cwd or NOWHERE), self.absolute(to, cwd or NOWHERE)
                name = os.path.basename(old)
                all_of_it = name == "*" or t.endswith("/.")                    # mv old/* new/
                old = places.entry(os.path.dirname(old) if name == "*" else old)
                old = "".join(places.before_move(old) or [old])
                for new in map(places.entry, [to] if all_of_it else lands(to, name, gone)):
                    places.MOVED.pop(new, None)
                    if new != old and len(places.MOVED) < 50:
                        places.MOVED[new] = old

    def link(self, name, leads_to):
        """From here on `name` leads to that other place."""
        name = places.entry(name)
        if len(places.LINKS) < 50 and leads_to != name:
            places.LINKS[name] = leads_to

    def moved_away(self, arg, p):
        """Moving something is deleting it from where programs look for it."""
        everything = os.path.basename(p) == "*"
        p = os.path.dirname(p) if everything else p
        shown = clean(nice_path(p, self.ctx), 80)
        if self.holds_guard(p):
            self.add("deny", "self-tamper", "This moves %s away, which SENTINEL needs to work" % shown)
        elif self.ctx.project in places.both_forms(p):
            if not everything:
                self.add("ask", "destroy", "This moves the whole project away from where this session works")
        elif self.is_vital(p, everything):
            self.add("deny", "destroy-critical", "This moves %s away" % shown)
        elif arg.glob and not everything:
            self.pattern_removal(p, p, True)
        elif os.path.basename(p) == ".claude" or places.is_settings(p):
            self.settings_file(p if p.endswith(".json") else p + "/settings.json", shown, "", "", True)

    def p_sed(self, run, reader):
        scripts, _, words = sed_script(run.args)
        if any(re.match(r"-[a-zA-Z]*i|--in-place", a.text) for a in run.args):
            for a in words:
                self.write_target(a, reader, " ".join(s.text for s in scripts))
        self.sed_files("\n".join(s.text for s in scripts), reader.cwds)

    def sed_files(self, script, folders):
        """The files that a sed script reads and writes by its own r and w."""
        for letter, name in actions(script):
            if letter in "rw" and name.strip() and not name.startswith(HOLE) and not self.device(name):
                for path in [self.absolute(name.strip(), folder or NOWHERE) for folder in folders]:
                    if letter == "w":
                        self.write_path(path)
                    else:
                        self.read_path(path)

    def p_perl(self, run, reader):
        """perl -i and ruby -i edit the files they are given. What follows the i in its word is the ending of a copy: -pie runs no code."""
        opts, words = script_options(run.prog, run.args)
        if any(n == "i" for n, _ in opts):
            code = "\n".join(v.text for n, v in opts if n in "eE" and v is not None and (n == "e" or run.prog == "perl"))
            for a in words if code else words[1:]:
                self.write_target(a, reader, code)

    p_ruby = p_perl

    def p_patch(self, run, reader):
        """The first word is the file it changes. Without one, the patch names them, below the folder it runs in or the one after -d."""
        opts, words = options(run.args, "BDFVYdgioprz", ("directory", "input", "output", "strip", "fuzz", "reject-file", "suffix", "prefix"))
        folder = next((v for n, v in opts if n in ("d", "directory") and v is not None), None)
        if any(n == "dry-run" for n, _ in opts):
            return
        for n, v in opts:
            if n in ("o", "output") and v is not None and v.text != "-":
                self.write_target(v, reader)
        if words and folder is None:
            self.write_target(words[0], reader)
        else:
            self.write_inside(folder, reader)

    def p_ssh_keygen(self, run, reader):
        """A new key is nobody's secret yet. Changing one that is there, or putting another in its place, is not for the agent."""
        named, does = option_value(run.args, "f", "", "abCDEFGIJmMnNOPrRsStTVwWYZz"), {c for a in run.args if re.fullmatch(r"-[a-zA-Z]+", a.text) for c in a.text[1:]}
        for p in [self.absolute(t, cwd or NOWHERE) for t in named.texts for cwd in reader.cwds] if named is not None else ():
            if does & set("pc") or os.path.lexists(p) and not does & set("ylBeiFRHDLQksMAKYU"):
                self.secret("store", p)

    def p_gzip(self, run, reader):
        """gzip, xz and their like put the packed file in the place of the one they are given."""
        opts, words = options(run.args, PACKERS.get(run.prog, ""), ("check", "format", "memlimit", "suffix", "threads", "block-size", "blocksize", "processes"))
        names = {n for n, _ in opts}
        if names & {"c", "stdout", "to-stdout", "l", "list", "t", "test"}:
            return
        for a in words:
            if names & {"k", "keep"}:
                self.write_target(Arg([t + ".gz" for t in a.texts], a.dynamic), reader)
            else:
                self.removal(a, bool(names & {"r", "recursive"}), reader.cwds)

    p_gunzip = p_pigz = p_unpigz = p_bzip2 = p_bunzip2 = p_xz = p_unxz = p_lzma = p_unlzma = p_compress = p_uncompress = p_gzip

    def p_chmod(self, run, reader):
        """chmod, chown and chgrp: one word says what changes, the others which files."""
        changes_mode = run.prog == "chmod"
        # chmod -r FILE: a mode, not an option
        less = next((a for a in run.args if changes_mode and re.fullmatch(r"-[rwxXstugoa0-7][rwxXstugoa,=+0-7-]*", a.text)), None)
        opts, words = options([a for a in run.args if a is not less], "", ("reference", "from"))
        names = {n for n, _ in opts}
        mode = less or (words.pop(0) if words and "reference" not in names else Arg(""))
        if changes_mode:
            self.gives_owner_rights(mode.text)
        for a in words:
            for p in [self.absolute(t, cwd or NOWHERE) for t in a.texts for cwd in reader.cwds]:
                shown = clean(nice_path(p, self.ctx), 80)
                if names & {"R", "recursive"} and {p, places.entry(p)} & (places.CRITICAL_DIRS | {self.ctx.home}):
                    self.add("deny", "destroy-critical", "This changes the permissions of everything in %s" % shown)
                elif self.is_guard(p) or changes_mode and takes_reading(mode.text, not p.endswith(".json")) and (
                        self.holds_guard(p) or self.holds_project(p)):
                    self.add("deny", "self-tamper", "This changes who can read %s, which SENTINEL needs to work" % shown)
                elif not changes_mode and self.holds_guard(p):
                    self.add("ask", "settings-change", "This changes who owns %s, which SENTINEL needs to work" % shown)
                elif not places.lies(p, self.writable()):
                    self.add("ask", "path-outside", "%s is outside the project" % shown, "path:" + nice_path(p, self.ctx))

    p_chown = p_chgrp = p_chmod

    def gives_owner_rights(self, mode):
        if re.search(r"^[+=]?0*[2-7]\d{3}$|[+=][rwxXt]*s", mode):
            self.add(self.ctx.policy.commands_privilege_escalation, "privilege", "This makes a program run with its owner's rights")

    # -- archives and copies of whole folders ----------------------------------
    def p_tar(self, run, reader):
        args, opts = list(run.args), []
        if args and re.fullmatch(r"[A-Za-z]+", args[0].text):        # tar xzf a.tgz: letters first, their values after
            letters = args.pop(0).text
            opts = [(c, args.pop(0) if c in "bCfFgIKNTVX" + self.gnu_letters(args) and args else None) for c in letters]
        more, words = options(args, "bCfFgIKNTVX" + self.gnu_letters(args), ("directory", "file", "files-from", "exclude-from", "exclude", "transform", "strip-components",
                                                      "to-command", "use-compress-program", "one-top-level", "owner", "group", "mode"))
        opts += more
        names = {n for n, _ in opts}
        folder = next((v for n, v in opts if n in ("C", "directory") and v is not None), None)
        if names & {"x", "extract", "get"}:
            if not names & {"O", "to-stdout"}:
                self.write_inside(folder, reader)
            if names & {"P", "absolute-names"}:
                self.ask_command("path-outside", "The archive itself decides where these files go (-P)")
        elif names & {"c", "r", "u", "A", "create", "append", "update", "concatenate"}:
            for n, v in opts:
                if n in ("f", "file") and v is not None and v.text != "-" and ":" not in v.text:
                    self.write_target(v, reader)
            self.whole_home([folder] if folder is not None and any(w.text in (".", "*") for w in words) else words, reader.cwds)
            if "remove-files" in names:
                for a in words:
                    self.removal(a, True, reader.cwds)

    def gnu_letters(self, args):
        """-H FORMAT and -L NUMBER of GNU tar. On macOS both stand alone."""
        texts = [a.text for a in args]
        return "".join(c for c, rx in (("H", r"(?:old)?gnu|pax|posix|ustar|v7"), ("L", r"\d+")) if any(re.fullmatch(rx, t) for t in texts))

    p_bsdtar = p_tar

    def p_unzip(self, run, reader):
        own = run.args[:len(run.args) - len(skip_options(run.args, "dPOI"))]           # behind the archive, -l is the name of a file in it
        if not {n for n, _ in options(own, "dPOI")[0]} & set("lptvZ"):                 # these list or test what is in it, or print it
            self.write_inside(next(option_values(run.args, "d", ""), None), reader)

    def p_7z(self, run, reader):
        words = positional(run.args)
        verb = words[0].text if words else ""
        if verb in ("x", "e") and not any(a.text == "-so" for a in run.args):
            folders = [Arg([t[2:] for t in a.texts], a.dynamic) for a in run.args if a.text.startswith("-o") and len(a.text) > 2]
            self.write_inside(folders[0] if folders else None, reader)
        if verb == "a":
            for a in words[1:2]:
                self.write_target(a, reader)
            self.whole_home(words[2:], reader.cwds)
            if any(a.text == "-sdel" for a in run.args):
                for a in words[2:]:
                    self.removal(a, True, reader.cwds)

    p_7za = p_7zz = p_7zr = p_7z

    def p_zip(self, run, reader):
        opts, words = options(run.args, "tnb", ("temp-path", "suffixes", "unzip-command"))
        if words:
            self.write_target(words[0], reader)
        self.whole_home(words[1:], reader.cwds)
        for a, b in zip(run.args, run.args[1:]):
            if a.text == "-TT":                      # the program that tests the archive
                self.shell(b.text, 1)
        if any(n in ("m", "move") for n, _ in opts):
            for a in words[1:]:
                self.removal(a, True, reader.cwds)

    def p_cpio(self, run, reader):
        folder = option_value(run.args, "D", "directory")
        if folder is not None:
            self.write_inside(folder, reader)

    def p_unrar(self, run, reader):
        words = positional(run.args)
        if len(words) > 2 and words[0].text in ("x", "e"):
            self.write_inside(words[-1], reader)

    def copied_here(self, words, opts, reader):
        """rsync and scp: the last word is where the files land."""
        names = {n for n, _ in opts}
        if len(words) < 2 or re.match(r"[^/]*:|\w+://", words[-1].text):
            self.whole_home(words[:-1] or words, reader.cwds)
            return
        self.write_inside(words[-1], reader)
        if any(n.startswith("delete") or n == "del" for n in names):       # empties whatever the source does not have
            for t in words[-1].texts:
                for cwd in reader.cwds:
                    self.remove_one(self.absolute(t, cwd or NOWHERE), True, True)
        if "remove-source-files" in names:
            for a in words[:-1]:
                self.removal(a, True, reader.cwds)
        self.whole_home(words[:-1], reader.cwds)

    def output_option(self, run, prog, reader):
        """gcc -o FILE, openssl -out FILE, python -m venv FOLDER, aws s3 cp s3://bucket/x FILE: where the result of a program goes."""
        files = [*option_values(run.args, *RESULT_FILE.get(prog, ("", ""))), *new_keys(run)]
        folders = [*option_values(run.args, *RESULT_FOLDER.get(prog, ("", "")))]
        for command, (skip, letters) in RESULT_WORD.items():
            first = command.split()
            words = positional(run.args, letters, RESULT_VALUES) if first[0] == prog else []
            if words and first[1:] == [w.text for w in words[:len(first) - 1]]:
                folders += [w for w in words[len(first) - 1 + skip:][:1] if ":" not in w.text]        # not a place in a container
        for judge, places_named in ((self.write_target, files), (self.write_inside, folders)):
            for a in places_named:
                if a.text != "-":
                    judge(a, reader)
        copy = from_bucket(run)
        if copy and copy[1][-1].text != "-":
            self.unpacks = True
            self.copied_here(copy[1], copy[0], reader)


def new_keys(run):
    """The files that openssl, mkcert or keytool would make here. Like .env from .env.example, only replacing one is a question."""
    if run.prog == "keytool" and not any(a.text.startswith("-gen") for a in run.args):
        return []
    return [b for a, b in zip(run.args, run.args[1:]) if a.text in KEY_MAKERS.get(run.prog, ())]


COPIES = {"cp", "mv", "ln", "install"}


def lands(to, name, gone):
    """Where something of this name comes to lie that is put to this place: in the folder there, or in the place of what is there. Both, when
    that is not sure."""
    inside = os.path.join(to, name)
    return [inside] if os.path.isdir(to) and not os.path.islink(to) and not gone else [to, inside]


def taken_away(run, reader):
    """Does the command take anything away before it gets to this program?"""
    return any(r.prog in ("rm", "mv", "rmdir", "unlink", "trash") for r in itertools.takewhile(lambda r: r is not run, reader.runs))


def copied(run):
    """[(source, target)] for a program in COPIES. The target is a file, or the folder that the source goes into."""
    opts, words = options(run.args, "tSmgo", ("target-directory", "suffix", "mode", "owner", "group"))
    into = next((v for n, v in opts if n in ("t", "target-directory") and v is not None), None)
    if run.prog == "ln" and len(words) == 1 and not into:
        into = Arg(".")
    return [(source, into or words[-1]) for source in (words if into else words[:-1])]


def from_bucket(run):
    """The options and the places of a copy that only fetches: a bucket first, this machine last. None for any other command, for an
    upload, and for a place with something computed in it: the name of what is asked for can carry data out."""
    opts, words = options(run.args, "", BUCKET_VALUES) if run.prog in BUCKETS else ([], [])
    verb = next((v for v in BUCKETS.get(run.prog, ()) if v.split() == [w.text for w in words[:len(v.split())]]), None)
    places_named = words[len(verb.split()):] if verb else []
    if len(places_named) == 1:
        places_named.append(Arg("."))                    # s3cmd get s3://bucket/x
    texts, remote = [t for a in places_named for t in a.texts], re.compile(r"[\w.+@ -]+:" if run.prog == "rclone" else r"\w+://")
    if not texts or any(a.dynamic for a in places_named) or not all(map(remote.match, texts[:-1])) or remote.match(texts[-1]):
        return None
    if verb == "sync" and run.prog == "rclone" or verb == "rsync" and any(n == "d" for n, _ in opts):
        opts.append(("delete", None))
    return opts, places_named


def bucket_files(run, cwd):
    """After such a copy ran: [(path, "net:BUCKET")]. One file put into a folder says nothing about the rest of that folder."""
    opts, places_named = from_bucket(run) or ([], [Arg("-")])
    to = os.path.normpath(os.path.join(cwd, places_named[-1].text))
    fills = {"sync", "rsync", "copy"} & set(run.words()) or any(n == "recursive" for n, _ in opts) or not os.path.isdir(to)
    out = []
    for source in (a.text for a in places_named[:-1]):
        path = to if fills else os.path.join(to, os.path.basename(source.rstrip("/")))
        if not is_within(cwd, path):
            out.append((path, "net:" + source.split("://")[-1].split("/")[0]))
    return out


def guard_starts(text):
    """How often a settings text starts SENTINEL: with a hook, or as a plugin that is switched on."""
    return len(re.findall(r'sentinel\.py|"sentinel@[^"]*"\s*:\s*true', text))


def takes_reading(mode, folder):
    """Does this mode of chmod keep the owner from reading the file, or from entering the folder?"""
    need = set("rx" if folder else "r")
    number = re.fullmatch(r"([-+=]?)([0-7]{1,5})", mode)
    if number:
        owner = int(number[2], 8) >> 6
        mode = "u%s%s%s" % (number[1] or "=", "r" * bool(owner & 4), "x" * bool(owner & 1))
    return any((not who or set(who) & set("ua")) and (sign == "-" and need & set(what.lower()) or sign == "=" and need - set(what.lower()))
               for who, sign, what in re.findall(r"([ugoa]{0,4})([-+=])([^-+=,]*)", mode))


def meets(pattern, path):
    """Folder by folder, as far as both go: could this shell pattern lead to the path, or to something in it?"""
    return all(fnmatch.fnmatchcase(y, x) and (not y.startswith(".") or x.startswith("."))
               for x, y in zip(pattern.rstrip("/").split("/"), path.split("/")))


def covers(pattern, path):
    """Does a shell pattern stand for this path, or for a folder it is in?"""
    return pattern.rstrip("/").count("/") <= path.count("/") and meets(pattern, path)
