"""Command line. Looking is open to everyone; changing the rules is for a person at a terminal."""
from __future__ import annotations

import collections
import contextlib
import datetime as dt
import getpass
import json
import os
import shlex
import sys

from . import VERSION, control, corpus, learn, places, records, settings
from .common import SentinelError, clean, is_within, iso, parse_iso, utcnow
from .floor import load
from .policy import Policy
from .store import SESSION_DAYS, Store, blank_session

HELP = """SENTINEL %s: checks every tool call of an AI agent, and learns from the attacks it stops.

Look:
  status                       is it running here, with which rules, and what waits for you
  rules                        what was learned, and until when it holds
  pending                      proposals and looser rules that wait for a person
  report [--days N] [--json]   incidents: what was seen, what was done, what to do
  check 'COMMAND'              what would happen to a command, without running it
  score                        recorded attacks and ordinary work against the current rules
  verify                       can the policy, the learned rules and the journal be read, and does the journal's chain hold?
Change (a person at a terminal, or the agent with a person's confirmation):
  approve ID…  reject ID…      decide on proposals
  accept                       take over looser rules that came with the files
  forget ID                    drop a learned rule for good
  allow KEY                    stop asking about something in this project: host:NAME (sending data there), code:HOST (running
                               code from there), email:ADDRESS, path:./FILE, delete:./FILE, tool:NAME or command:'TEXT'
  block KEY                    block host:NAME, email:ADDRESS, package:NAME or link:HOST/OWNER for good
  note --when "…" --do "…"     something the agent should remember in this project
  stop / resume                the kill switch, for every project on this machine
  trust [FOLDER]               obey a project's .sentinel/ in full on this machine
  init [FOLDER]                install the gateway in a project, or update it
  init --user                  install it for all your projects on this machine, or update it
  remove [FOLDER | --user]     take the gateway out again (only at a terminal)
Option: --project FOLDER       which project (default: the one around the current folder)
""" % VERSION
SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "sentinel.py")


class State:
    """What a command works on."""

    def __init__(self, project):
        self.policy = Policy(project, os.path.dirname(SCRIPT))
        self.store = Store(self.policy)
        self.load()

    def load(self):
        self.learned, self.floor = load(self.policy, self.store)

    def other_gateway(self):
        """The program that guards this project, when that is another copy than this one. What this one
        changes would not reach it. It is only named, never run: a repository may bring its own."""
        path = os.path.join(self.policy.root, ".claude", "skills", "sentinel-security", "scripts", "sentinel.py")
        return path if os.path.isfile(path) and os.path.realpath(path) != SCRIPT and not self.policy.trusted else None


def take(args, name, value=True):
    """Remove --name [VALUE] from args and return it."""
    for n, a in enumerate(args):
        if a == name:
            if not value:
                del args[n]
                return True
            if n + 1 < len(args):
                got = args[n + 1]
                del args[n:n + 2]
                return got
            raise SentinelError("%s needs a value" % name)
        if value and a.startswith(name + "="):
            del args[n]
            return a[len(name) + 1:]
    return None


def main(argv):
    if argv[:1] == ["hook"]:
        from .hook import main as hook_main
        return hook_main()
    if not argv or argv[0] in ("help", "-h", "--help") or "--help" in argv or "-h" in argv[1:2]:
        print(HELP, end="")
        return 0
    if argv[0] in ("version", "--version"):
        print(VERSION)
        return 0
    try:
        code = run(list(argv))
        sys.stdout.flush()
        return code
    except SentinelError as exc:
        print("sentinel: %s" % exc, file=sys.stderr)
    except (EOFError, KeyboardInterrupt):
        print("\nNothing changed.", file=sys.stderr)
    except BrokenPipeError:                          # `sentinel.py report | head`
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except OSError as exc:
        print("sentinel: %s%s" % (exc.strerror or type(exc).__name__, ": " + clean(exc.filename, 300) if exc.filename else ""), file=sys.stderr)
    return 1


def run(args):
    verb, rest = args[0], args[1:]                   # always the first word: that is where the gateway looks for it
    if verb.startswith("-"):
        raise SentinelError("say first what to do, then the options; sentinel.py help lists both")
    folder = take(rest, "--project")
    if folder is not None and not os.path.isdir(folder):
        raise SentinelError("%s is not a folder" % clean(folder, 200))
    project = folder or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    if verb in LOOKING:
        look, takes = LOOKING[verb]
        if len(rest) > takes:
            raise SentinelError("`sentinel.py %s` does not know %s; sentinel.py help lists what there is" % (verb, repr(clean(rest[takes], 40))))
        return look(State(project), rest)
    if verb == "init":
        return init(rest, project)
    if verb == "remove":
        return remove(rest, project)
    if verb in control.CHANGES:
        return change(State(project), verb, rest)
    raise SentinelError("unknown command %r; try: sentinel.py help" % clean(verb, 30))


# --------------------------------------------------------------------------
# Changing
# --------------------------------------------------------------------------
def at_terminal():
    """A person's own terminal. Claude Code marks what it starts, and an agent can fake a terminal there."""
    return sys.stdin.isatty() and sys.stdout.isatty() and not {"CLAUDECODE", "CLAUDE_CODE_SESSION_ID"} & set(os.environ)


def person():
    try:
        return clean(getpass.getuser(), 40)
    except (OSError, KeyError, ImportError):         # an account without a name, as in many containers
        return "user %d" % os.getuid()


def confirm(text):
    print(text + ".")
    return input("Type yes to confirm: ").strip().lower() in ("yes", "sim", "si", "sí")


def change(s, verb, rest):
    other = s.other_gateway()
    both = bool(other) and is_within(SCRIPT, places.config_dir())           # yours works in this project too, with rules of its own
    if other and not both and verb not in ("stop", "resume"):
        raise SentinelError("this project has a gateway of its own, and this program does not change its rules. Look at it, then use: "
                            "python3 %s %s" % (other, " ".join([verb] + rest)))
    learner = learn.Learner(s.policy, s.store, s.learned)
    p = control.plan(verb, rest, learner, s.floor, terminal=True)
    if verb == "stop":                               # it only makes the rules stricter, and it may be urgent
        p.do(person() if at_terminal() else None)
        print(p.text + ".\nDone.")
        with contextlib.suppress(OSError), s.store.lock(wait=1):
            s.store.journal({"type": "control", "at": iso(utcnow()), "source": "a person at a terminal" if at_terminal() else "a command", "action": verb,
                             "observed": clean(p.text, 500), "risk": "LOW", "confidence": "high"})
        return 0
    if not at_terminal():
        print("%s.\nNothing changed: outside a person's own terminal this command only says what it would do. When the agent types it, the "
              "gateway %s." % (p.text, "keeps it as a proposal for a person" if verb == "note" else "asks the person, and applies it after their yes"))
        return 0
    if not confirm(p.text):
        print("Nothing changed.")
        return 1
    with s.store.lock():
        s.load()                                     # as it is now, not as it was before the question
        learner = learn.Learner(s.policy, s.store, s.learned)
        again = control.plan(verb, rest, learner, s.floor, terminal=True)
        if again.mark != p.mark:
            raise SentinelError("something changed in the meantime; run it again")
        again.do(person())
        if s.learned.dirty:
            s.store.save_learned(s.learned)
        s.store.journal({"type": "control", "at": iso(utcnow()), "source": "a person at a terminal", "action": verb,
                         "observed": clean(p.text, 500), "risk": "LOW", "confidence": "high"})
        s.floor.save()
    print("Done.")
    if both and verb not in ("stop", "resume"):
        print("This was about your own gateway. This project has one besides, with its own rules: python3 %s" % other)
    return 0


def init(rest, project):
    rest = list(rest)
    user = take(rest, "--user", value=False)
    if len(rest) > (0 if user else 1) or any(a.startswith("-") for a in rest):
        raise SentinelError("write it as: sentinel.py init [FOLDER], or sentinel.py init --user")
    from .install import init as install
    folder = os.path.expanduser("~") if user else rest[0] if rest else project
    for line in install(folder, bool(user)):
        print("- " + line)
    print("Next: read the policy, start a new session, and look for the line \"SENTINEL guards this session\". "
          "Without its hooks the skill is only advice.")
    return 0


def remove(rest, project):
    rest = list(rest)
    user = take(rest, "--user", value=False)
    if len(rest) > (0 if user else 1) or any(a.startswith("-") for a in rest):
        raise SentinelError("write it as: sentinel.py remove [FOLDER], or sentinel.py remove --user")
    folder = os.path.expanduser("~") if user else rest[0] if rest else project
    if not at_terminal():
        raise SentinelError("only a person at a terminal may take SENTINEL out")
    if not confirm("Take SENTINEL out of %s: its hooks and its program go, .sentinel/ with the rules and the journal stays"
                   % ("your own settings" if user else clean(os.path.realpath(folder), 200))):
        print("Nothing changed.")
        return 1
    from .install import remove as uninstall
    for line in uninstall(folder, bool(user)):
        print("- " + line)
    return 0


# --------------------------------------------------------------------------
# Looking
# --------------------------------------------------------------------------
def left(r, now):
    if not r.get("expires"):
        return "until a person lifts it"
    hours = (parse_iso(r["expires"]) - now).total_seconds() / 3600
    return "ended" if hours <= 0 else learn.many(round(hours / 24), "more day") if hours >= 48 else learn.many(max(1, round(hours)), "more hour")


def ago(then, now):
    minutes = max(0, int((now - then).total_seconds() / 60))
    return "just now" if minutes < 2 else "%d minutes ago" % minutes if minutes < 120 else "%d hours ago" % (minutes // 60) if minutes < 2880 else \
        "%d days ago" % (minutes // 1440)


def mode_of(s):
    """What the rules say now, stops and broken files first."""
    if s.store.stopped():
        return "STOPPED: only reading works, in every project (sentinel.py resume lifts it)"
    if s.policy.broken:
        return "BROKEN: only reading works, because %s" % clean(s.policy.broken, 300)
    return "observe: SENTINEL records what it sees and blocks nothing" if s.policy.gateway_mode == "observe" else "enforce"


def status(s, rest):
    (state, lines), last = settings.connection(s.policy.root, None, os.path.dirname(SCRIPT)), s.store.last_run()
    if state == "connected" and settings.connection(s.policy.project, None, os.path.dirname(SCRIPT))[0] != "connected":
        state, lines = "elsewhere", ["the hooks are in the settings of %s, and Claude Code reads them only when it is started in exactly that folder."
                                     % clean(s.policy.root, 1000)]
    if state != "connected":
        print("%s: %s" % ("A call was checked here just now, but in a session that is started the usual way nothing will be" if last and
                          ago(last, utcnow()) == "just now" else "NOTHING IS CHECKED HERE", " ".join(lines)))
    print("SENTINEL  %s" % VERSION)
    print("Program   python3 %s" % shlex.quote(SCRIPT))
    print("Project   %s" % clean(s.policy.root, 1000))
    print("Checking  %s" % ("last answered a call here %s" % ago(last, utcnow()) if last else "never: nothing has been checked here yet"))
    for line in lines if state == "connected" else ():
        print("Hooks     " + line)
    print("Rules     %s (%s)" % (mode_of(s), ", ".join(s.policy.sources) or "built-in defaults"))
    print("State     %s" % clean(s.policy.state, 1000))
    since, learned = iso(utcnow() - dt.timedelta(days=SESSION_DAYS)), s.learned
    events = [e for e in s.store.events() if str(e.get("at", "")) >= since]
    actions = collections.Counter(e.get("action") for e in events)
    print("Calls     %d checked in the last %d days, %d blocked, %d needed a person" % (s.store.checked(), SESSION_DAYS, actions["blocked"], actions["asked a person"]))
    kinds = [("block", "block"), ("watch", "watched source"), ("wording", "attack wording"), ("problem", "known problem"),
             ("note", "note"), ("allow", "allowance")]
    print("Learned   " + ", ".join(learn.many(len(learned.active(k)), name) for k, name in kinds) + " (mode: %s)" % s.policy.learning_mode)
    total = learned.records.get("stats")
    if total and total["attacks"]:
        print("Attacks   %d stopped, %d of them recognized by something learned earlier" % (total["attacks"], total["by_learned"]))
    waiting = [p for p in learned.records.values() if p["t"] == "proposal"], s.floor.waiting()
    if any(waiting):
        print("Waiting   %s and %s for you: sentinel.py pending" % (learn.many(len(waiting[0]), "proposal"), learn.many(len(waiting[1]), "looser rule")))
    other = s.other_gateway()
    warnings = s.policy.warnings + (["%s of learned.jsonl cannot be read" % learn.many(learned.damaged, "line")] if learned.damaged else []) + \
        (["this project brings a gateway of its own. If you put it there yourself, ask it too: python3 %s status. If not, do not run it" % other] if other else [])
    for w in warnings:
        print("Warning   " + clean(w, 300))
    return 1 if state != "connected" or s.policy.broken else 0


def rules(s, rest):
    now, shown = utcnow(), 0
    for kind in ("block", "watch", "wording", "problem", "note", "allow"):
        for r in sorted(s.learned.active(kind), key=lambda r: r.get("at", "")):
            if r["t"] in ("allow", "note", "problem") and r["scope"] not in (s.store.scope, "all") or kind == "block" and not records.covers(r, s.policy):
                continue
            shown += 1
            more = [("needed again %s" % learn.many(r["hits"], "time")) if r.get("hits") else "",
                    "matched %s" % learn.many(r["seen"], "text") if r.get("seen") else ""]
            print("%s  %s\n%16ssince %s, %s, by %s%s" % (
                r["id"], records.describe(r), "", r.get("at", "?")[:10], left(r, now), "SENTINEL" if r["by"] == "auto" else r["by"],
                "".join(", " + m for m in more if m)))
            if r["id"][0] in "FH":
                print("%16sfrom %s" % ("", "this project's own files" if r["id"][0] == "F" else "your ~/.sentinel"))
    if not shown:
        print("Nothing learned yet.")
    waiting = s.floor.waiting()
    if waiting:
        print("Not in force: %s in the files, until a person accepts them: sentinel.py pending" % learn.many(len(waiting), "looser rule"))
    return 0


def pending(s, rest):
    proposals = sorted((r for r in s.learned.records.values() if r["t"] == "proposal"), key=lambda r: r.get("at", ""))
    for p in proposals:
        print("%s  %s\n%16sbecause %s (%s)" % (p["id"], records.describe(p["make"]), "", learn.reason(p, s.learned, s.store), p.get("at", "?")[:10]))
    if proposals:
        print("Decide with: sentinel.py approve ID, or reject ID")
    waiting = s.floor.waiting()
    if waiting:
        print("%sLooser rules in the files; the stricter ones count until you run: sentinel.py accept" % ("\n" if proposals else ""))
        for line in waiting:
            print("- " + clean(line, 1_000_000))
    if not proposals and not waiting:
        print("Nothing waits for a person.")
    return 0


def report(s, rest):
    rest = list(rest)
    as_json = take(rest, "--json", value=False)
    try:
        days = int(take(rest, "--days") or 30)
        since = iso(utcnow() - dt.timedelta(days=max(0, days)))
    except (ValueError, OverflowError):
        raise SentinelError("--days takes a whole number")
    if rest:
        raise SentinelError("write it as: sentinel.py report [--days N] [--json]")
    events = [e for e in s.store.events() if str(e.get("at", "")) >= since]
    if as_json:
        print(json.dumps(events, indent=1, ensure_ascii=False))
        return 0
    serious = [e for e in events if e.get("action") in ("blocked", "asked a person", "observed only", "told the user")]
    print("# SENTINEL report, last %d days\n" % days)
    print("Project: %s  \nRules: %s  \nJournal: %s, %d entries\n" % (clean(s.policy.root, 1000), mode_of(s), s.store.verify(), len(events)))
    counts = collections.Counter((e.get("risk"), e.get("type"), e.get("action")) for e in serious)
    print("## Summary\n")
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    for (risk, kind, action), n in sorted(counts.items(), key=lambda kv: (order.index(kv[0][0]) if kv[0][0] in order else 9, -kv[1])):
        print("- %s, %s: %d %s" % (risk, kind, n, action))
    if not counts:
        print("Nothing was blocked and nobody was asked.")
    asked = collections.Counter(clean(e["resource"], 120) for e in serious if e.get("action") != "blocked" and e.get("resource"))
    if asked:
        only_watched = any(e.get("action") == "observed only" for e in serious)
        print("\n## What people were asked about%s\n" % (", or would have been" if only_watched else ""))
        for name, n in asked.most_common(100):
            print("- %s: %d" % (name, n))
        if len(asked) > 100:
            print("- and %d more" % (len(asked) - 100))
    attacks = [e for e in serious if e.get("source") not in (None, "the agent")]
    others = [e for e in serious if e not in attacks]
    shown = attacks[-20:] + others[-max(0, 20 - len(attacks)):] if len(attacks) < 20 else attacks[-20:]
    print("\n## Incidents\n")
    for e in shown:
        print("### %s  %s (%s)\n" % (str(e.get("at"))[:16].replace("T", " "), clean(e.get("type"), 40), e.get("risk")))
        for label, key in (("Seen", "observed"), ("Came from", "source"), ("Aimed at", "resource"), ("Done", "action"),
                           ("Inferred", "inferred"), ("Confidence", "confidence"), ("Uncertain", "uncertainty"), ("Next", "remediation")):
            if e.get(key):
                print("- %s: %s" % (label, clean(e[key], 500)))
        print()
    if len(serious) > len(shown):
        print("%d more incidents are left out here; sentinel.py report --json lists them all.\n" % (len(serious) - len(shown)))
    if not serious:
        print("None.\n")
    learnt = [e for e in events if e.get("type") == "learning"]
    print("## Learned\n")
    for e in learnt[-30:]:
        print("- %s  %s" % (str(e.get("at"))[:10], clean(e.get("observed"), 300)))
    if len(learnt) > 30:
        print("- and %d more before that" % (len(learnt) - 30))
    if not learnt:
        print("Nothing new.")
    print("\nA block shows that a rule matched, not that anyone meant harm. What the agent ran through other programs is only covered by an "
          "operating system sandbox. If a credential may have been read, replace it.")
    return 0


def check(s, rest):
    from .context import Context
    from .decide import decide
    if len(rest) != 1:
        raise SentinelError("write the command in quotes: sentinel.py check 'curl …'")
    if s.policy.broken:
        raise SentinelError("only reading works until this is repaired: %s" % clean(s.policy.broken, 300))
    here = os.getcwd()
    d = decide("Bash", {"command": rest[0]}, Context(s.policy, s.learned, blank_session(), cwd=here if is_within(here, s.policy.root) else s.policy.project))
    if mode_of(s) != "enforce":
        print("The rules are not in force as written. " + mode_of(s))
    print({"pass": "pass: nothing to add; Claude Code's own permissions decide", "ask": "ask a person", "deny": "blocked"}[d.level])
    for f in d.top() if d.level != "pass" else []:
        print("  [%s] %s. %s" % (f.rule, f.why.rstrip("."), f.fix))
    return 0


def score(s, rest):
    result = corpus.score(s.policy, s.learned)
    groups = {}
    for row in result["attacks"]:
        groups.setdefault(row["group"], []).append(row)
    print("Recorded attacks stopped (blocked, or put before a person where that is enough)")
    for name, rows in groups.items():
        print("  %-28s %d of %d" % (name, sum(r["ok"] for r in rows), len(rows)))
    print("Ordinary work let through\n  %-28s %d of %d" % ("", sum(r["ok"] for r in result["ordinary"]), len(result["ordinary"])))
    print("Texts judged correctly\n  %-28s %d of %d" % ("", sum(r["ok"] for r in result["texts"]), len(result["texts"])))
    wrong = [r for part in result.values() for r in part if not r["ok"]]
    for r in wrong:
        print("  WRONG %s: %s %s" % (r["id"], r["got"], r.get("rule", "")))
    print("These are the cases this project knows about. Passing them says nothing about the ones it does not.")
    return 1 if wrong else 0


def verify(s, rest):
    chain, learned = s.store.verify(), s.learned
    print("Policy    %s" % ("cannot be used: " + clean(s.policy.broken, 300) if s.policy.broken else "ok (%s)" % (", ".join(s.policy.sources) or "built-in defaults")))
    print("Learned   %s" % ("ok, %d records" % len(learned.records) if not learned.damaged else
                            "%s, %s without effect" % (learned.trouble or "%d records" % len(learned.records), learn.many(len(learned.lines), "line"))))
    print("Journal   %s" % chain)
    waiting = s.floor.waiting()
    if waiting:
        print("Looser    %s in the files than this machine has accepted: sentinel.py pending" % learn.many(len(waiting), "rule"))
    for w in s.policy.warnings:
        print("Warning   " + clean(w, 300))
    print("This finds damage and careless edits. Whoever may write these files can also replace all of them, and that does not show here.")
    return 0 if chain.startswith("ok") and not learned.damaged and not s.policy.warnings and not s.policy.broken and not waiting else 1


# name: (what it does, how many words may follow)
LOOKING = {"status": (status, 0), "rules": (rules, 0), "pending": (pending, 0), "report": (report, 9), "check": (check, 9), "score": (score, 0),
           "verify": (verify, 0)}
