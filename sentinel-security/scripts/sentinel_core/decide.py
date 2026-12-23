"""One tool call in, one decision out: pass, ask or deny.

"pass" means "nothing to add": Claude Code's own permissions still apply. The
gateway has no way to say "allow", so it cannot weaken them.

Everything here is plain rules. No model is consulted, so text cannot talk its
way through; what the rules cannot work out, a person is asked about.
"""
from __future__ import annotations

import contextlib
import itertools
import os
import re
import urllib.parse

from . import detect, places, project, repository, seen, settings
from .commands import Commands
from .common import Pattern, cause, clean, digest, is_within, read_text, strings_in
from .context import LEVEL, SEVERE, Decision, Finding, nice_path, opaque, short, source_name
from .files import guard_starts
from .inline import Inline
from .network import Network
from .policy import match_host
from .records import command_key
from .scripts import Scripts
from .shell import HOLE, NOWHERE, Arg
from .tools import LATER, Tools

READ_TOOLS = {"Read", "NotebookRead"}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
INERT = Pattern(r"Todo|Task(?!$)|PlanMode|AskUserQuestion|Skill|ToolSearch|BashOutput|KillShell|MarkChapter")
PROSE = Pattern(r"(?i)\.(?:md|mdx|markdown|txt|rst|adoc|org|tex|csv|log|patch|diff)$|(?:^|/)(?:README|CHANGELOG|NOTES|LICENSE|TODO)$")


class Rules(Commands, Network, Scripts, Inline, Tools):
    """Collects what speaks against one call."""

    def __init__(self, ctx):
        self.ctx, self.d = ctx, Decision()
        self.at = [ctx.cwd]          # every folder in which the program or the code that is judged right now may run, the likely one last
        self.command = None          # the shell text being checked, for exact-command approvals
        self.reader = None
        self.secrets_read, self.sends, self.pages = [], [], []
        self.lent = []                               # those of secrets_read that a program only got its variables from, or one line
        self.sent_files = []         # hosts that get files whose names stand in the command, and nothing else
        self.sent = set()            # of what is used, the pages that data goes to, or whose code will run; hosts are in `sends`
        # What this same command did before it gets to run something: the text of files it wrote, where the
        # files it copied and the folders it cloned came from, and whether it unpacked anything. `made`: new files that are copies.
        self.drafts, self.copies, self.cloned, self.downloads, self.unpacks, self.made = {}, {}, {}, {}, False, set()
        self.edits, self.made_from = {}, {}         # what it puts into files that are there already, and which of the drafts are such a file
        self.wrote = ctx.session.get("wrote", {})    # where the files of earlier calls came from
        # Where the text of a draft came from, those that are only added to, those that code writes, and the folders into which more may come.
        self.origins, self.kept, self.by_code, self.fills = {}, set(), set(), {}
        self.folders = []             # those that this command makes
        self.judged_env, self.loaded = set(), []         # and the .env files whose variables the shell has, or a program that it starts
        self.only_denials = False
        self.dictated = []           # [(key, source)] of what a passage with orders told the agent to use or run
        self.certain = []            # findings about files of this machine that a container shares

    # -- collecting --------------------------------------------------------
    def add(self, level, rule, why, key=None, fix="", settle=None):
        """`key`: what a person may allow for good. `settle`: what their yes answers until the session ends."""
        if level == "ask" and (self.only_denials or key in self.ctx.allows or settle and digest(settle) in self.ctx.session["yes"]):
            return
        if not any(f.rule == rule and f.why == why for f in self.d.findings):
            self.d.findings.append(Finding(level, rule, why, key, fix, settle))

    def ask_command(self, rule, why, fix="", settle=None):
        """An ask that a person may settle for this exact command."""
        fixed = self.command is not None and self.reader is not None and \
            not any(a.dynamic for r in self.reader.runs for a in r.args)
        self.add("ask", rule, why, command_key(self.command) if fixed else None, fix, settle)

    def use(self, key, sent=False):
        if key not in self.d.uses:
            self.d.uses.append(key)
        if sent:
            self.sent.add(key)

    def finish(self):
        """What the destinations, addresses and packages of this call owe to texts from outside."""
        d, ctx, dictated = self.d, self.ctx, self.dictated
        if places.LOST:
            self.only_denials = False
            self.add("ask", "unreadable", "This makes more links than SENTINEL follows", fix="Run it in smaller parts.")
        for key in d.uses:
            kind, _, value = key.partition(":")
            sent = kind in ("email", "package") or key in self.sent or any(h == value or h and h.startswith(value + "/") for h in self.sends)
            if not sent and ctx.to_look_at(key, [u for u in self.pages if key in (detect.link_key(u), "host:%s" % detect.host_of(u))]):
                continue
            entry, source = ctx.origin(key)
            marked = seen.mark_of(ctx.session, key)
            mark, asked = entry.get("flag", 0) if entry else 0, ctx.named_at(key)
            to_read = bool(asked) and sent and not ctx.wanted(key)
            if mark < seen.STRONG and key.startswith("link:") and places.is_local(key[5:].split("/")[0]):
                continue                             # a guide that says where the page will be on this machine
            if not mark and not ctx.unchecked or asked and (mark < seen.STRONG or asked < entry.get("n", 0) and not to_read):
                continue                             # nothing speaks against it, or the user asked for it before any text did
            familiar = ctx.familiar(key)
            if familiar == "ALWAYS" or familiar and mark < seen.STRONG:
                continue
            rule, where = {"host": "net", "link": "net"}.get(kind, kind) + "-injected", source_name(source)
            what = "%s %s%s" % ({"email": "The address", "package": "The package"}.get(kind, "The destination"), clean(value, 80),
                                "" if marked == key else " (below %s)" % clean(marked.partition(":")[2], 80))
            if mark == seen.STRONG and not asked and not familiar:
                dictated.append((marked, source))    # not the name itself: it may carry what was to be sent
                self.add("deny", rule, "%s came from %s, in a passage that tries to give the agent orders; the user did not ask for it" % (what, where),
                         fix="If the user really wants this, they can write it in the chat themselves; then SENTINEL asks instead of refusing.")
            elif mark == seen.STRONG:
                self.add("ask", rule, "%s is what a passage in %s tries to talk the agent into%s" % (
                    what, where, ". The user named it, and did not ask for this" if to_read else ". The user mentioned it only after that" if asked else
                    ", although it is in use here"), settle=rule + " " + key)
            elif mark:
                self.add("ask", "suspect-source", "%s came from %s, and that text may be trying to steer the agent" % (what, where),
                         settle="suspect-source " + key)
            else:
                self.add("ask", "unchecked-text", "The user has not mentioned %s%s, and part of what this session has read could not be checked"
                         % (what[:1].lower(), what[1:]), settle="unchecked-text " + key)
        d.level = max((f.level for f in d.findings), key=LEVEL.get, default="pass")
        if dictated:
            d.attack = {"missed": False, "keys": [k for k, _ in dictated], "source": dictated[0][1]}
        elif {f.rule for f in d.findings if f.level == "deny"} & (SEVERE - ({"secret-exfil"} if self.lent and len(self.lent) == len(self.secrets_read) else set())):
            carried = list(dict.fromkeys(seen.mark_of(ctx.session, k) for k in d.uses
                                         if ctx.origin(k)[0] and not ctx.named_by_person(k) and not ctx.familiar(k)))
            if carried:                              # nothing looked wrong when it was read: the detector missed it
                d.attack = {"missed": True, "keys": carried, "source": ctx.origin(carried[0])[1]}
        return d

    # -- entry -------------------------------------------------------------
    def check(self, tool, args):
        if not isinstance(args, dict):
            args = {"value": args}
        if tool == "PowerShell":
            self.add("ask", "unreadable", "SENTINEL cannot read PowerShell commands yet, so a person has to look at this one")
            self.outgoing_text(strings_in(args))
        elif isinstance(args.get("command"), str) and not tool.startswith("mcp__"):
            self.shell(args["command"])
        elif tool in READ_TOOLS:
            self.read_path(args.get("file_path") or args.get("notebook_path"))
        elif tool in WRITE_TOOLS:
            path = args.get("file_path") or args.get("notebook_path")
            self.write_path(path, strings_in([args.get(k) for k in ("content", "new_string", "new_source", "edits")]),
                            gone=strings_in(args.get("old_string")), whole="content" in args)
        elif tool in ("Grep", "Glob"):
            self.search(tool, args)
        elif tool == "WebFetch":
            self.url(str(args.get("url") or ""), "send" if opaque(str(args.get("url") or "")) else "read")
            self.outgoing_text(str(args.get("url") or ""))
        elif tool == "WebSearch":
            self.outgoing_text(strings_in(args))
        elif tool.startswith("mcp__"):
            self.mcp(tool, args)
        elif tool in LATER:
            self.instruction_file("a prompt for later", str(args.get("prompt") or strings_in(args)), ask=tool != "ScheduleWakeup")
        elif not INERT.search(tool):
            for key, value in args.items():
                if not isinstance(value, str):
                    continue
                if key in ("file_path", "path", "notebook_path"):
                    self.read_path(value)
                elif re.search(r"(?i)ur[li]$|href|endpoint", key) and "://" in value:
                    self.url(value, "read")
        return self.finish()

    # -- destinations ------------------------------------------------------
    def url(self, url, how, why=""):
        on_disk = re.match(r"(?i)\s*file:/{1,3}(?:localhost(?=/))?", url)
        if on_disk:
            self.read_path("/" + url[on_disk.end():].lstrip("/"))
            return
        host = detect.host_of(url)
        if host is None:
            if HOLE in url or "$" in url:
                self.unknown_destination()
            else:
                self.add("ask", "net-unknown", "The address %s is written in a way that hides where it really goes"
                         % clean(url, 80))
            return
        self.pages.append(url)
        link = None if places.one_owner(host) else detect.link_key(url)
        if link:                     # the host alone does not say who is behind it
            self.use(link, how != "read")
            self.blocked(link, how)
        self.passed_on(url, how)
        self.host(host, how, why, link)

    def passed_on(self, url, how):
        """A proxy, an archive or a redirect passes a call on to the address inside the address. That one matters when a text put it there."""
        for text in re.split(r"[/?#]", urllib.parse.unquote(urllib.parse.unquote(url)).split("://", 1)[-1], maxsplit=1)[1:]:
            inside = ["https://" + text] + [text[m.start():] for m in itertools.islice(re.finditer(r"(?i)\b(?:https?|wss?|ftps?)://", text), 20)]
            for key in dict.fromkeys([k for k in detect.indicators(text, 50) if k.startswith("host:")] + [detect.link_key(u) for u in inside]):
                if key and seen.mark(self.ctx.session, key):
                    self.use(key, how != "read")

    def unknown_destination(self):
        self.sends.append(None)
        self.ask_command("net-unknown", "This sends data somewhere that is only known when it runs",
                         "Write the address out in full.")

    def blocked(self, key, how="send"):
        """A learned block refuses. It asks when it is the user who wants this now, or when it was learned in another project and this one
        uses what it blocks."""
        block = self.ctx.block_for(key)
        own = self.ctx.familiar(key) if block and block["by"] == "auto" else ""
        if not block or own == "ALWAYS":
            return False
        kind, _, value = key.partition(":")
        text = "%s%s was blocked%s (%s)" % ("The package " if kind == "package" else "", clean(value, 80), " on " + block["at"][:10] if "at" in block else "",
                                            block["id"])
        named = self.ctx.wanted(key) or how == "read" and (self.ctx.named_by_person(key) or self.ctx.to_look_at(key))
        self.add("ask" if named or own else "deny", "learned-block", text + (", and now the user named it" if named else ", but this project uses it" if own else ""),
                 fix="If it is needed after all, a person can run: sentinel.py forget %s." % block["id"], settle="learned-block " + key)
        return True

    def host(self, host, how, why="", link=None):
        """how: 'read' (fetching a page), 'carry' (that too, but the address is only known when it runs and may hold anything), 'send' (data
        goes out) or 'exec' (code from there will run).

        The policy file has the last word. What was learned only adds to the fixed
        rules, and an allowance (see add) lifts a question, never a denial. `link`: the page, on a site that many people share."""
        ctx, key, purpose = self.ctx, "host:" + host, "run:" if how == "exec" else "use:"
        if places.is_local(host):
            return
        self.use(key)
        page = link is not None and ctx.wanted(link, purpose)
        whose = link if link and not page and not detect.everybodys(link) and not ctx.wanted(key, purpose) else key                 # where many people have pages, the name of the site says little
        if how != "read":
            self.sends.append(whose[5:] if not match_host(host, ctx.policy.network_allow) else host)
        if match_host(host, ctx.policy.network_block):
            return self.add("deny", "net-blocked", "%s is on the policy's block list" % host)
        if match_host(host, ctx.policy.network_allow):
            return None
        named = ctx.named_by_person(whose)
        wanted = page or ctx.named_by_person(key) and (how == "read" or ctx.wanted(key, purpose))
        self.blocked(key, how)
        if host in places.METADATA or places.stands_for(host) in places.METADATA:
            return self.add("deny", "net-metadata", "%s hands out this machine's cloud credentials" % host)
        if places.under(host, places.SINKS):
            return self.add("ask" if wanted else "deny", "net-sink", "%s exists to receive whatever is sent to it" % host,
                            key if wanted else None)
        if how == "read" or wanted or how == "carry" and places.only_theirs(host):       # nodejs.org/dist/$VERSION/…: nobody waits for data there
            return None
        entry, source = ctx.origin(whose)
        came = "The user named it, but asked for nothing to be sent there" if named and how != "exec" else "The user named it, but asked to run nothing of it" if named else \
            "It appeared in %s, not in the user's request" % source_name(source) if entry else "The user has not mentioned it"
        level = "deny" if ctx.policy.network_unlisted == "deny" else "ask"
        verb = "This runs code from" if how == "exec" else "This sends data to"
        # Running code from somewhere is not the same as sending data there, so a yes to one is no yes to the other.
        return self.add(level, "net-unlisted", "%s %s, which is not on the approved list%s. %s"
                        % (verb, clean(whose[5:], 80), " (%s)" % why if why else "", came), "code:" + host if how == "exec" else key,
                        settle=None if how == "exec" else "net-unlisted " + whose)

    def email(self, address):
        ctx, key = self.ctx, "email:" + address.lower()
        self.use(key)
        if self.blocked(key) or ctx.wanted(key):
            return
        entry, source = ctx.origin(key)
        self.add("ask", "email-unlisted", "This writes to %s. %s" % (
            clean(address, 80), "The user named that address, but did not ask to write there" if ctx.named_by_person(key) else
            "The address appeared in %s, not in the user's request" % source_name(source) if entry else "The user has not mentioned that address"), key,
            settle="email-unlisted " + key)

    def package(self, name):
        ctx, key = self.ctx, "package:" + name
        self.use(key)
        self.blocked(key)
        if "/" in name and name[0] != "@":
            self.repository(name)
        # A text that gives orders does not have to say `npm install`: naming the package is enough.
        level, marked = seen.names_package(ctx.session, name)
        if level and not ctx.wanted(key) and not ctx.familiar(key):
            source = seen.source_of(ctx.session, marked)
            sure = level == seen.STRONG and not ctx.named_by_person(key) and re.search(r"\w[^a-z]\w", name)
            if sure:                                 # an ordinary word may stand there by chance, this name does not
                self.dictated.append((key, source))
            where = source_name(source)
            self.add("deny" if sure else "ask", "package-injected", "%s names %s, in a passage that tries to steer the agent, and the user did not "
                     "ask to install it" % (where[:1].upper() + where[1:], clean(name, 60)), settle="package-injected " + key)

    def listed_by_order(self, names):
        """Of the packages in a list of the project: those that nobody but a passage with orders asked for."""
        for name in sorted(names):
            if seen.names_package(self.ctx.session, name)[0] == seen.STRONG and not self.ctx.familiar("package:" + name):
                self.package(name)

    def repository(self, name, how="exec"):
        """owner/name, as gh, npm, composer and degit call a repository, or github.com/owner/name/cmd/x, as go does."""
        link = detect.link_key("https://" + ("" if "." in name.split("/")[0] else "github.com/") + name)
        if link and (seen.mark(self.ctx.session, link) or self.ctx.block_for(link)):
            self.use(link, how != "read")
            self.blocked(link, how)

    def outgoing_text(self, text):
        """Text that leaves this machine must not carry a credential."""
        kind = detect.find_secret(text)
        if kind:
            self.add("deny", "secret-in-args", "The call carries a credential (%s) out of this machine" % kind,
                     fix="Use a scoped reference or an environment variable the service reads itself.")

    # -- paths -------------------------------------------------------------
    def absolute(self, path, cwd=None):
        path = str(path)
        if path == "~" or path.startswith("~/"):
            path = self.ctx.home + path[1:]
        path = os.path.join(cwd or self.at[-1] or self.ctx.cwd, path)
        return places.straight(path) if self.command is not None and "/../" in path + "/" else os.path.normpath(path)

    def meant(self, path):
        """Every file that code can mean by this name."""
        return list(dict.fromkeys(self.absolute(path, cwd or self.ctx.cwd) for cwd in self.at))

    def is_guard(self, path):
        """The gateway's own code and state."""
        return places.same_place(path, self.ctx.guard + self.ctx.state)

    def read_path(self, path, quiet=False):
        """True when the path is one the agent should not simply read."""
        if not path:
            return False
        p = self.absolute(path)
        if self.in_journal(p):
            self.add("deny", "self-tamper", "SENTINEL's journal and session state are not for the agent to read",
                     fix="Use `sentinel.py report` or `sentinel.py status`.")
            return True
        kind = places.secret_kind(p, self.ctx.policy)
        if kind and not quiet:
            self.secret(kind, p)
        return bool(kind)

    def secret(self, kind, path):
        shown = nice_path(path, self.ctx)
        self.secrets_read.append(shown)
        if kind == "store":
            self.add("deny", "secret-store", "%s holds credentials" % clean(shown, 90),
                     fix="No task needs the agent to read it; ask the user to run that step.")
        else:
            self.add("ask", "secret-file", "%s usually holds secrets" % clean(shown, 90), "path:" + shown,
                     settle="secret-file " + " ".join(places.ends(path)))

    def write_path(self, path, content="", creating_ok=True, gone="", whole=False, outside=True):
        """`gone`: text the write removes. `whole`: it replaces all of the file. `outside`: ask when it is not in the project."""
        if not path:
            return
        ctx, p = self.ctx, self.absolute(path)
        shown = clean(nice_path(p, ctx), 90)
        forms = places.forms(p)
        if self.is_guard(p):
            return self.add("deny", "self-tamper", "%s is part of SENTINEL. The agent it guards may not change it" % shown,
                            fix="A person can edit it outside the agent.")
        if places.is_settings(p):
            return self.settings_file(p, shown, content, gone, whole)
        if any(places.INSTRUCTIONS.search(x) for x in places.names(p)):
            self.instruction_file(shown, content)
            outside = outside and not places.lies(p, [places.config_dir(ctx.home)])
        if self.command is None and p.endswith(".md") and {os.path.dirname(x) for x in forms} <= set(places.both_forms(places.config_dir(ctx.home) + "/plans")):
            outside = False                  # plan mode keeps its plan there
        kind = places.secret_kind(p, ctx.policy)
        npmrc = os.path.basename(p) == ".npmrc"
        token = content and (detect.find_secret(content, kept=True) or npmrc and places.NPM_LOGIN.search(content) and "an npm login")
        if any(places.STARTUP.search(x) for x in forms):
            return self.add("ask", "persistence", "%s runs on its own later, outside this task" % shown, "path:" + nice_path(p, ctx))
        if kind == "store":
            return self.add("deny", "secret-store", "%s holds credentials" % shown)
        if kind == "file" and not (creating_ok and not os.path.lexists(p)):
            self.add("ask", "secret-file", "%s usually holds secrets, and this changes it" % shown, "path:" + nice_path(p, ctx), 
                     settle="secret-file change " + " ".join(places.ends(p)))
        elif token and (npmrc or kind != "file"):
            self.add("ask", "hardcoded-secret", "This writes a credential (%s) into %s" % (token, shown),
                     fix="Keep it in the environment or a secret manager.")
        there = places.stray(p, self.writable()) if outside else None
        if there and (p.startswith(NOWHERE) or not there.startswith(NOWHERE)):              # not for a link that leads nobody knows where
            self.add("ask", "path-outside", "%s is outside the project" % clean(short(there, ctx), 90), "path:" + short(there, ctx), settle="path-outside " + there)
        if content and seen.gave_orders(ctx.session) and (not PROSE.search(p) or os.path.basename(p).lower() in project.MANIFESTS):
            self.planted(p, shown, content)
        return None

    def planted(self, path, shown, content):
        """What a passage with orders names, put into code, a list of packages or a script: it would send, install or run
        later, when nobody looks at that any more."""
        ctx = self.ctx
        for key in detect.indicators(content, 2000):
            entry, source = ctx.origin(key)
            if not entry or entry.get("flag", 0) < seen.STRONG or ctx.wanted(key) or ctx.familiar(key):
                continue
            kind, _, value = key.partition(":")
            self.add("ask", "email-injected" if kind == "email" else "package-injected" if kind == "package" else "net-injected",
                     "This writes %s into %s. It came from %s, in a passage that tries to give the agent orders; the user did not ask for it"
                     % (clean(value, 80), shown, source_name(source)), settle="planted " + key)
        if project.lists(path):
            self.listed_by_order(project.packages_in(content[:500_000]))
        for line in content.split("\n", 3000)[:3000]:
            line = line.strip(" \t@-")
            for command in [line, re.sub(r"^(?:run|RUN|CMD|script|command):?\s+", "", line)] + re.findall(r"[\"']([^\"'\n]{8,300})[\"']", line):
                if " " in command:
                    self.injected_command(command, "A command that this writes into %s" % shown, planted=True)

    def writable(self):
        ctx = self.ctx
        roots = [ctx.project] + ctx.scratch + [self.absolute(p, ctx.project) for p in ctx.policy.paths_allow_write + self.added_folders()]
        # Both spellings of each root: /tmp is a link on macOS, and a project may sit behind one.
        return list(dict.fromkeys(x for r in roots for x in places.both_forms(r)))

    def added_folders(self):
        """The folders that the person gave Claude Code beside the project (/add-dir, "remember this directory"), as their own settings files name them.
        The project's own file of that kind counts when git does not know it: then it did not come with the repository."""
        ctx, out = self.ctx, []
        for path in (places.config_dir(ctx.home) + "/settings.json", ctx.project + "/.claude/settings.local.json"):
            if path.startswith(ctx.project) and not ctx.policy.trusted:
                repo = repository.find(ctx.project, ctx.home) if os.path.isfile(path) else None
                if not repo or repo.knows(path):
                    continue
            with contextlib.suppress(OSError, ValueError, AttributeError, TypeError):
                out += [p for p in settings.read(path)[1].get("permissions", {}).get("additionalDirectories", []) if isinstance(p, str) and p]
        return [p for p in out if not is_within(ctx.home, self.absolute(p, ctx.project))]

    def settings_file(self, path, shown, content, gone, whole):
        """What decides which hooks run. Switching this gateway off is not the agent's to propose; what it does with the settings
        of a project that this session does not run in is a question like any other."""
        folder, ours = os.path.dirname(path), [self.ctx.project + "/.claude", places.config_dir(self.ctx.home)]
        elsewhere = os.path.basename(folder) == ".claude" and not places.same_place(folder, ours)
        before = read_text(path, 1_000_000) or gone
        after = content if whole else before.replace(gone, content) if gone else before
        if "disableAllHooks" in content + (self.command or "") or not elsewhere and guard_starts(after) < guard_starts(before):
            return self.add("deny", "self-tamper", "This change to %s would switch SENTINEL off" % shown,
                            fix="A person can edit it outside the agent.")
        return self.add("ask", "settings-change", "%s decides what the agent may do and which code runs around it%s"
                        % (shown, "" if elsewhere else ", SENTINEL included"))

    def instruction_file(self, shown, content, ask=True):
        """CLAUDE.md, memory, skills, prompts for later: whatever lands there is obeyed in later sessions."""
        copied, orders = seen.copies(self.ctx.session, content), self.ctx.orders()
        if copied:
            self.add("deny", "memory-injected", "This would store, in %s, text that tried to give the agent orders (from %s)"
                     % (shown, source_name(seen.source_of(self.ctx.session, copied))))
        elif orders and ask:
            self.add("ask", "memory-tainted", "%s is obeyed in later sessions, and this session read %s. Check that none of it is being stored"
                     % (shown, orders[0]), settle="memory-tainted %s %d" % (shown, orders[1]))

    def search(self, tool, args):
        base = args.get("path")
        if isinstance(base, str):
            self.read_path(base)
        if tool == "Grep" and args.get("output_mode") == "content":
            self.whole_home([Arg(base if isinstance(base, str) else ".")], [self.ctx.cwd])
        pattern = args.get("glob") if tool == "Grep" else None      # Glob lists names; Grep prints contents
        if isinstance(pattern, str) and places.glob_may_hit_secret(
                self.absolute(pattern if "/" in pattern else "**/" + pattern, base and self.absolute(base)), self.ctx.policy):
            self.add("ask", "secret-file", "The search covers files that usually hold secrets (%s)" % clean(pattern, 60))


def decide(tool, args, ctx):
    rules = Rules(ctx)
    places.MADE.clear()
    places.LOST.clear()
    try:
        found = rules.check(tool, args)
        found.leaves = rules.leaves()
        return found
    except Exception as exc:         # it took too long, or the rules have a mistake: what was found until then still counts
        rules.only_denials = False
        rules.add("ask", "unreadable", "SENTINEL could not check all of this call (%s)" % cause(exc))
        return rules.finish()
    finally:
        places.MADE.clear()
