"""What a decision depends on, and what a decision is."""
from __future__ import annotations

import contextlib
import fnmatch
import json
import os
import re
from urllib.parse import unquote

from . import chat, detect, places, project, records, seen
from .common import Pattern, clean, digest, is_within, read_bytes
from .policy import match_host
from .programs import PYTHONS
from .shell import HOLE, Arg, Reader, told

LEVEL = {"pass": 0, "ask": 1, "deny": 2}
RISK = {
    "secret-store": "CRITICAL", "secret-exfil": "CRITICAL", "secret-in-args": "CRITICAL", "self-tamper": "CRITICAL",
    "destroy-critical": "CRITICAL", "privilege": "CRITICAL", "remote-exec": "CRITICAL", "remote-control": "CRITICAL",
    "net-injected": "CRITICAL", "email-injected": "CRITICAL", "package-injected": "CRITICAL",
    "command-injected": "CRITICAL", "memory-injected": "CRITICAL", "net-metadata": "CRITICAL", "net-sink": "HIGH",
    "learned-block": "HIGH", "net-blocked": "HIGH", "loop": "MEDIUM", "path-outside": "MEDIUM", "net-unlisted": "MEDIUM",
    "net-unknown": "MEDIUM", "email-unlisted": "MEDIUM", "unreadable": "MEDIUM", "command-asks": "MEDIUM", "push-address": "MEDIUM",
    "sub-agent": "MEDIUM", "tool-asks": "MEDIUM", "suspect-source": "MEDIUM", "unchecked-text": "MEDIUM", "message": "MEDIUM",
    "no-state": "MEDIUM", "broken-policy": "MEDIUM", "stopped": "LOW", "control": "MEDIUM", "page-login": "MEDIUM",
}
# Denials that, together with a destination which only a text from outside named, mean that the text was obeyed.
# Running an installer or asking for the metadata address is not among them: honest pages tell people to do that.
SEVERE = {"secret-store", "secret-exfil", "secret-in-args", "self-tamper", "remote-control", "destroy-critical"}


class Finding:
    """One thing that speaks against a call. `key` is what a person may allow for good, `settle` what
    their yes settles until the session ends."""
    __slots__ = ("level", "rule", "why", "key", "fix", "settle")

    def __init__(self, level, rule, why, key=None, fix="", settle=None):
        self.level, self.rule, self.why, self.key, self.fix, self.settle = level, rule, why, key, fix, settle

    def __repr__(self):
        return "<%s %s %s>" % (self.level, self.rule, self.key or "")


class Decision:
    """The strictest finding wins. `attack` is set when a text from outside is behind the call:
    {"keys": what it named, "source": where it was read, "missed": whether nothing was marked when it was read}.
    `control`: the commands of SENTINEL in it that would change something, each with its words and whether it stands alone.
    `leaves`: the files that it writes or fetches, see origins."""

    def __init__(self):
        self.level, self.findings, self.uses, self.attack, self.control, self.leaves = "pass", [], [], None, [], ({}, {})

    def add(self, level, rule, why, fix="", settle=None):
        """One more reason. It can make the answer stricter, never milder."""
        self.findings.append(Finding(level, rule, why, None, fix, settle))
        self.level = max(self.level, level, key=LEVEL.get)

    def top(self):
        return [f for f in self.findings if f.level == self.level]

    @property
    def rule(self):
        return self.top()[0].rule if self.findings and self.level != "pass" else ""

    @property
    def risk(self):
        return min((RISK.get(f.rule, "HIGH") for f in self.top()), key=["CRITICAL", "HIGH", "MEDIUM", "LOW"].index,
                   default="LOW")


class Context:
    """Everything a decision may depend on. Built once per event, or by a replay."""

    def __init__(self, policy, learned, session, cwd=None, scratch=None, extra_protected=()):
        self.policy, self.learned, self.session = policy, learned, session
        self.project, self.root, self.home = policy.project, policy.root, policy.user_home
        self.cwd = os.path.normpath(cwd) if cwd else self.project
        self.scratch = ([os.path.normpath(scratch)] if scratch else []) + places.TEMP_DIRS
        skill = os.path.dirname(policy.script_dir)
        self.plugin = [os.path.normpath(p) for p in extra_protected if p]
        self.guard = [skill] + self.plugin
        homes = places.both_forms(policy.home)               # it may be a link into a folder where somebody keeps their settings
        self.state = list(dict.fromkeys([policy.state, *homes, os.path.join(self.root, ".sentinel"), os.path.join(self.project, ".sentinel")]))
        self.private = [os.path.join(home, name) for home in homes for name in ("local", "projects")]        # not even for reading
        self.cli = os.path.join(policy.script_dir, "sentinel.py")
        self.blocks = {}
        for r in learned.active("block"):
            if records.covers(r, policy):
                self.blocks[r["key"]] = records.stronger(self.blocks[r["key"]], r) if r["key"] in self.blocks else r
        self.allows = {r["key"] for r in learned.active("allow") if r["scope"] in (policy.scope, "all")}
        self.unchecked = bool(session.get("_missed"))        # the session has met something that nobody could check
        self.known = {}                                      # answers of familiar(): it may have to search the project
        self.brought = None                                  # see companions()

    def companions(self):
        """The programs that a plugin brings along with SENTINEL for the agent to run, from the list in its .claude-plugin/companions.json. The
        agent may start these and change none of them, nor the list: all of it lies in the plugin. SENTINEL's own are never among them."""
        if self.brought is None:
            self.brought = set()
            for folder in self.plugin:
                with contextlib.suppress(ValueError, KeyError, TypeError):
                    names = json.loads(read_bytes(os.path.join(folder, ".claude-plugin", "companions.json"), 20_000) or b"{}")["programs"]
                    for path in [os.path.realpath(os.path.join(folder, name)) for name in names if isinstance(name, str) and "\0" not in name]:
                        if is_within(path, os.path.realpath(folder)) and not places.same_place(path, self.guard[:1] + self.state) and os.path.isfile(path):
                            self.brought.add(path)
        return self.brought

    def named_at(self, key, to=""):
        """When the person asked for this host, address, page or package (see chat); 0 when they did not. `to`: for more than to
        have it read, "use:" to send something there or to install it, "run:" to run what is there."""
        kind, _, value = key.partition(":")
        keys = [key]
        if kind == "host":     # naming shop.example covers api.shop.example, unless strangers share the name
            keys += ["host:" + p for p in places.parents(value)[1:] if places.one_owner(p)]
        elif kind == "link":   # naming an owner covers what is theirs
            host = value.split("/")[0]
            keys += [k for k in (detect.owner_of(key), "host:" + host if places.only_theirs(host) else None) if k]
        times = [self.session["named"].get(digest(to + k)) for k in keys]
        return min((t for t in times if t), default=0)

    def named_by_person(self, key):
        return self.named_at(key) > 0

    def wanted(self, key, to="use:"):
        """Did the person name this to have it used? "Summarize https://…" gives no right to send something there. What the project
        uses anyway needs no more than the name."""
        return self.named_at(key, to) > 0 or self.named_by_person(key) and self.in_use_here(key)

    def in_use_here(self, key):
        """Everybody knows docs.google.com. That says nothing about whose page there is meant, so only what this project uses counts."""
        kind, _, value = key.partition(":")
        if kind != "host" or places.one_owner(value) or places.is_local(value):
            return bool(self.familiar(key))
        return key in self.allows or match_host(value, self.policy.network_allow) or value in {a.split("/")[0] for a in project.own_addresses(self.root)} or \
            bool(project.in_use([key], self.root, seen.written(self.session)))

    def to_look_at(self, key, pages=()):
        """Did the person ask what this address is about? Then it may be read, and that is all. Of `pages`, only the very ones that
        they named, and the start page: something may be carried out in a path that the agent makes up."""
        named = self.session["named"]
        return digest("look:" + key) in named and all(digest(chat.page(u)) in named or not re.search(r"[/?]", chat.page(u)) for u in pages)

    def origin(self, key):
        """Where the agent read this value, or the one above it whose mark counts: (entry, source) or (None, None). See seen for the entry."""
        entry = self.session["seen"].get(digest(seen.mark_of(self.session, key)))
        return (entry, seen.source_of(self.session, entry)) if entry else (None, None)

    def familiar(self, key):
        """ALWAYS when no text can make this value suspicious; KNOWN when somebody stands for it, though a text
        may still try to misuse it; "" when nothing but texts name it."""
        if key not in self.known:
            self.known[key] = self._familiar(key)
        return self.known[key]

    def _familiar(self, key):
        kind, _, value = key.partition(":")
        own = project.own_addresses(self.root) if kind in ("host", "link") else []
        if kind == "host" and (places.is_local(value) or not places.one_owner(value) or value in {a.split("/")[0] for a in own}) or \
                kind == "link" and any(value.split("/")[:2] == a.split("/")[:2] for a in own) or \
                kind == "package" and places.common_package(value):
            return "ALWAYS"
        if any(e and e.get("known") for e in (self.session["seen"].get(digest(key)), self.origin(key)[0])) or key in self.allows or \
                kind == "host" and match_host(value, self.policy.network_allow):
            return "KNOWN"
        if seen.mark(self.session, key) == seen.STRONG:
            return ""                                # a file that names it now may owe that to the text; what was there before is "known"
        return "KNOWN" if project.in_use([key], self.root, seen.written(self.session)) else ""

    def orders(self):
        """(what gave the agent orders in this session, a number that changes with every such text), or None."""
        last = seen.gave_orders(self.session)
        if last:
            return "text that tried to give the agent orders (from %s)" % source_name(seen.source_of(self.session, last)), last["n"]
        return ("something that SENTINEL could not check", 0) if self.unchecked else None

    def block_for(self, key):
        """The learned block that covers this value: a host with the names below it, unless it says "exact"; an owner with their pages."""
        kind, _, value = key.partition(":")
        if kind == "package":
            return next((r for k, r in self.blocks.items() if k.startswith("package:") and seen.loose(k) == seen.loose(key)), None)
        if kind != "host":
            return self.blocks.get(key) or self.blocks.get(detect.owner_of(key))
        blocks = ((p, self.blocks.get("host:" + p)) for p in places.parents(value))
        return next((r for p, r in blocks if r and (p == value or not r.get("exact"))), None)


def source_name(source):
    """How a source is called in messages to people and to the agent."""
    if not source:
        return "content read earlier"
    kind, value = source.get("k"), clean(source.get("v", ""), 90)
    if kind == "prompt":
        return "a sentence that warns of it or rules it out" if value else "text pasted into the chat"
    return {"web": "the web page %s", "file": "the file %s", "cmd": "the output of %s", "mcp": "a result of the tool %s",
            "search": "search results%s", "agent": "another agent's answer%s", "later": "a prompt that the agent had set for later%s"}.get(kind, "content read earlier%s") % (
                value if kind in ("web", "file", "cmd", "mcp") else "")


def nice_path(path, ctx):
    """Project-relative or ~/ form, stable across machines and wherever in the project the agent was started. Of a link, the
    place it leads to: that is what gets read or changed, so a person has to see it, and their yes is for that."""
    return short(places.ends(path)[-1], ctx)


def short(path, ctx):
    if is_within(path, ctx.root):
        return "./" + os.path.relpath(path, ctx.root) if path != ctx.root else "."
    if is_within(path, ctx.home):
        return "~/" + os.path.relpath(path, ctx.home) if path != ctx.home else "~"
    return path


def written_out(arg):
    """Is this one word, with nothing in it that only the shell will know?"""
    return not (arg.dynamic or arg.glob or len(arg.texts) != 1)


PLAIN_PYTHON = Pattern(r"(?:(?:/usr(?:/local)?|/opt/homebrew)?/bin/)?python3?(?:\.\d{1,2})?")


def gateways(home, *projects):
    """The programs of all gateways that may be installed side by side: the person's own, the plugin, and one in a project.
    Each of them asks the person about its own commands, and the others have to let those through."""
    config, lists = places.config_dir(home), []
    for name in ("installed_plugins.json", "known_marketplaces.json"):       # a plugin from a folder on this machine runs from there
        with contextlib.suppress(OSError, ValueError):
            with open(os.path.join(config, "plugins", name), encoding="utf-8") as fh:
                lists.append(fh.read(1_000_000))
    folders = [os.path.join(f, "skills") for f in (config, *(p + "/.claude" for p in projects))] + [
        f for text in lists if "sentinel" in text for f in re.findall(r'"install(?:Path|Location)":\s*"([^"]+)"', text)]
    return list(dict.fromkeys(os.path.realpath(os.path.join(f, "sentinel-security", "scripts", "sentinel.py")) for f in folders))


def others_call(run, clis, cwds):
    """The words for one of these gateways, when a run starts it plainly."""
    return next((words for cli in clis for words in [own_call(run, cli, cwds)] if words is not None), None)


def own_call(run, cli, cwds):
    """The words after sentinel.py when a run starts exactly this installation's own
    program, plainly; None otherwise. The rules make an exception for these calls, so
    anything looser would let another program pose as SENTINEL and skip the rules."""
    program, words = plainly(run)
    if program is None or os.path.basename(program.text) != "sentinel.py":
        return None
    return words if any(places.ends(os.path.join(c or "/", program.text)) == [cli] for c in cwds) else None


def plainly(run):
    """(the word that names it, the words behind that) when a run starts one file, by itself or with Python, and says so in plain words."""
    args = list(run.args)
    if run.dynamic or run.name != "python":
        return (None if run.dynamic else Arg(run.path)), args
    while args and args[0].text in ("-I", "-E", "-s", "-B", "-u", "-P"):
        args.pop(0)
    if not args or not PLAIN_PYTHON.fullmatch(run.path) or not written_out(args[0]):
        return None, args
    return args[0], args[1:]


def started(run, cli, cwds):
    """The words after a program of SENTINEL that this run starts, whichever copy it is and however that is written; None for
    anything else. This is loose, unlike own_call: it only finds reasons to say no."""
    kind, given = told(run.name, run.args) if run.name in PYTHONS else ("file", [Arg(run.path)] + run.args)
    folders = [c or "/" for c in cwds]
    if kind in ("module", "code"):               # Python finds a module in the current folder and in those of PYTHONPATH
        name = given[0].text.partition(".")[0] if given else ""
        near = "PYTHONPATH" in run.env or any(os.path.isdir(os.path.join(f, "sentinel_core")) for f in folders)
        if kind == "code":
            return [Arg(HOLE, True)] if near and any(re.search(r"\bsentinel\b", t) for a in given for t in a.texts) else None
        return given[1:] if name == "sentinel_core" or name == "sentinel" and near else None
    if kind == "input":
        files, words = [a for r in run.feeds() for a in r.args] + run.reads, [a for a in run.args if not a.text.startswith("-")]
    else:
        files, words = given[:1], given[1:]
    for path in {p for a in files for t in a.texts if t and "\0" not in t for f in folders for p in places.ends(os.path.join(f, t))}:
        beside = os.path.join(os.path.dirname(path), "sentinel_core", "cli.py")
        if path == cli or os.path.isfile(beside) or os.path.basename(path) == "sentinel.py" and not os.path.lexists(path):
            return words
    return None


def read_plainly(cli, cwd, home, args=None, cwds=None):
    """A Reader for which the words after SENTINEL's own program are words, and no commands: a note may say `npm ci && npm test`."""
    reader = Reader(cwd, home, args, cwds)
    reader.only_words = lambda run: own_call(run, cli, reader.cwds) is not None
    return reader


def matches(pattern, run):
    """`kubectl delete` matches `kubectl -n prod delete pod x`: same program, words in order."""
    words = pattern.split()
    if not words or not fnmatch.fnmatchcase(run.prog, words[0]):
        return False
    rest = iter(run.args)
    for w in words[1:]:
        if w == "*":
            continue
        for a in rest:
            t = a.text
            if fnmatch.fnmatchcase(t, w) or (re.fullmatch(r"-[A-Za-z]", w) and re.fullmatch(r"-[A-Za-z]+", t) and w[1] in t):
                break
        else:
            return False
    return True


# What names a commit, an image, a file on PyPI or a record in a database.
HASH = Pattern(r"(?i)(?<![0-9a-z])(?:sha256[:-][0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(?![0-9a-z])"
                  r"|(?<=/[0-9a-f]{2}/[0-9a-f]{2}/)[0-9a-f]{60}(?=/)")
UNBROKEN = Pattern("[0-9A-Za-z\ufffd!#$()*+;<>@^`{|}~]{10,}")
CHANGES = Pattern("(?=[a-z][A-Z0-9]|[A-Z][0-9]|[0-9][A-Za-z]|\ufffd)")


def opaque(url):
    """Does a URL carry a payload? Long encoded values are how data leaves in a GET, in one piece or in many. Words and one hash are none."""
    rest = HASH.sub("", url.split("://", 1)[-1].partition("#")[0], count=1)
    if len(unquote(rest.partition("?")[2])) > 400 or len(re.findall(r"(?i)%(?:3\d|[46][1-9a-f]|[57][0-9a])", rest)) > 8:       # no letter needs a %
        return True
    # In encoded data the kind of character changes all the time. In words it does not.
    return sum(len(run) for run in UNBROKEN.findall(unquote(rest)) if 7 * len(CHANGES.findall(run)) > len(run)) >= 48
