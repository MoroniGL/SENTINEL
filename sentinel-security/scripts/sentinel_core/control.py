"""The commands that change what SENTINEL enforces, and who may give them.

A person at a terminal gives them directly. The agent may type them too, but
then the command itself changes nothing: the gateway shows the person exactly
what would change, and applies it only after they confirmed that prompt. What
was confirmed is kept as a hash of the records themselves; if the command would
do anything else by then, nothing is applied.
"""
from __future__ import annotations

import os

from . import detect, learn, places, records
from .commands import CHANGES
from .common import SentinelError, clean, is_within, iso, read_file, utcnow
from .context import written_out
from .floor import load
from .policy import Policy, difference, match_host
from .store import Store, atomic_write

TIGHTENS = {"note", "stop"}                    # the agent may: a note waits for a person, and a stop only stops
AT_TERMINAL = {"remove"}                       # not even with a person's yes in a prompt
LOOSENS = CHANGES - TIGHTENS - AT_TERMINAL     # a person must confirm
MAX_LINES, MAX_TEXT = 12, 1500                 # more than this nobody reads in a prompt


class Plan:
    """What a command would do, in words a person can judge, and the function that does it.
    `what` is everything that will be written."""

    def __init__(self, text, what, do):
        self.text, self.do = text, do
        self.mark = records.whole([text, what])


def only(calls):
    """(verb, arguments) of the one command that changes something in SENTINEL. Raises SentinelError when there are several,
    or when it is mixed with other things: a person must see all of what they confirm. `calls`: see Decision."""
    run, given, alone = calls[0]
    verb, args = given[0].text, [a.text for a in given[1:]]
    if not written_out(given[0]) or verb.startswith("-"):
        raise SentinelError("write the command right after sentinel.py, and write it out")
    if verb == "hook":
        raise SentinelError("only Claude Code itself may call the hook")
    if verb in AT_TERMINAL:
        raise SentinelError("only a person at a terminal may do that: sentinel.py %s" % verb)
    if not alone or run.writes or run.reads or run.stdin or run.env or run.dynamic or not all(map(written_out, run.args)):
        raise SentinelError("run `sentinel.py %s …` on its own, with everything written out" % verb)
    return verb, args


def key_of(kind, text):
    """host:NAME and the like, in the form in which rules keep them."""
    noun, _, value = text.partition(":")
    if noun == "command" and kind == "allow" and value.strip():
        return records.command_key(value), value.strip()
    if noun in ("host", "code"):
        value = detect.normal_host(value) or value
    elif noun in ("path", "delete") and value and not value.startswith(("./", "~/", "/")):
        value = "./" + value                         # as people write it
    elif noun == "email":
        value = value.lower()
    elif noun == "package":
        value = detect.normal_package(value) or value
    key = "%s:%s" % (noun, value)
    if noun not in records.FITS[kind] or not value or noun in ("command", "run") or not records.KEYS[noun](value):
        raise SentinelError("%s cannot be read; write one of %s" % (
            repr(clean(text, 60)), ", ".join("%s:…" % k for k in records.FITS[kind] if k != "run")))
    return key, None


def plan(verb, args, learner, floor, terminal=False):
    """Check a command and describe it. Raises SentinelError when it makes no sense. At a `terminal` long lists can be read."""
    learned, store, policy = learner.learned, learner.store, learner.policy
    if verb in ("approve", "reject"):
        if not args or len(set(args)) > 5:
            raise SentinelError("name one to five proposals; `sentinel.py pending` lists them")
        chosen = [learned.records.get(a) for a in dict.fromkeys(args)]
        for a, p in zip(dict.fromkeys(args), chosen):
            if not p or p["t"] != "proposal":
                raise SentinelError("there is no proposal %s" % clean(a, 20))
        act = learn.person_approves if verb == "approve" else learn.person_rejects
        return Plan("%s: %s" % ("Approve" if verb == "approve" else "Reject for good", "; ".join(
            "%s, %s (%s)" % (p["id"], records.describe(p["make"]), learn.reason(p, learned, store)) for p in chosen)),
            chosen, lambda who: [act(learner, p, who) for p in chosen])
    if verb == "forget":
        r = learned.find(args[0]) if len(args) == 1 else None
        if not r or r["t"] in ("proposal", "dismissed", "stats"):
            raise SentinelError("name one learned rule; `sentinel.py rules` lists them")
        return Plan("Forget %s: %s. SENTINEL will not learn it again" % (r["id"], records.describe(r)), r,
                    lambda who: learn.person_forgets(learner, r, who))
    if verb in ("allow", "block"):
        if len(args) != 1:
            raise SentinelError("name one thing, such as host:%s" % ("api.example.com" if verb == "allow" else "evil.example"))
        key, label = key_of(verb, args[0])
        noun, _, value = key.partition(":")
        if verb == "allow":
            if noun in ("path", "delete") and (value.startswith("/") or places.is_store(value) or ".sentinel" in value.split("/")):
                raise SentinelError("only a person editing policy.toml may allow that")
            if noun in ("path", "delete") and (value.endswith("/") or set(value) & set("*?[") or noun == "path" and os.path.isdir(
                    os.path.join(policy.root, os.path.expanduser(value)))):
                raise SentinelError("this is for one file and not for a folder; folders to write in belong under [paths] allow_write in policy.toml")
            if label and detect.redact(label) != label:
                raise SentinelError("this command contains credentials, and what is allowed is written into a file; keep them in a variable or a file")
            if label and clean(label, 400) != label:
                raise SentinelError("this command cannot be shown to a person as it is: it is too long, or has odd characters in it")
            r = learn.allowance(key, store.scope, label)
        else:
            if noun == "host" and match_host(value, policy.network_allow):
                raise SentinelError("policy.toml allows %s, and the policy has the last word; change it there" % value)
            r = records.check({"t": "block", "key": key})
        return Plan("%s%s" % ("In this project, " if verb == "allow" else "For good, ", records.describe(r)), r,
                    lambda who: learn.decided(learner, r, who))
    if verb == "note":
        r, because = learn.note(learner, *_flags(args, ("--when", "--do")))
        return Plan(records.describe(r), r, lambda who: learn.decided(learner, r, who) if who else suggested(learner, r, because))
    if verb == "stop":
        _nothing_more(verb, args)
        return Plan("Stop: only reading works, in every project on this machine, until a person runs `sentinel.py resume`", "",
                    lambda who: store.stop("%s %s" % (iso(utcnow()), clean(who or "the agent", 60))))
    if verb == "resume":
        _nothing_more(verb, args)
        if not store.stopped():
            raise SentinelError("SENTINEL is not stopped")
        return Plan("Lift the stop: the agent may act again, within the rules", "", lambda who: os.unlink(store.stop_path))
    if verb == "accept":
        _nothing_more(verb, args)
        lines = floor.waiting()
        if not lines:
            raise SentinelError("nothing waits: the rules are the ones this machine has accepted")
        what = [w[:3] for w in policy.waits], lines, list(learned.kept.values())        # without what counted before: any event may tidy that up
        return Plan("Accept looser rules: " + listed(lines, "sentinel.py accept", terminal), what,
                    lambda who: floor.accept())
    if verb == "trust":
        return _trust(args, policy, terminal)
    if verb == "init":
        return Plan("This installs SENTINEL: it adds files, and hooks in Claude Code's settings (%s)" % clean(" ".join(args) or "this project", 200), "", None)
    raise SentinelError("unknown command %s" % clean(verb, 20))


def listed(lines, command, terminal=False):
    """Changes for a person to read, all of them and in full. In a prompt nobody reads a hundred of them."""
    lines = [clean(x, 1_000_000) for x in lines]
    if terminal:
        return "".join("\n- " + x for x in lines)
    if len(lines) > MAX_LINES or sum(map(len, lines)) > MAX_TEXT:
        raise SentinelError("this changes too much for one question; a person can read all of it at a terminal: %s" % command)
    return "; ".join(lines)


def suggested(learner, r, because):
    if learner.policy.learning_mode == "off":
        raise SentinelError("learning is switched off in policy.toml")
    if not learner.propose(r, because):
        raise SentinelError(learner.why)


def _nothing_more(verb, args):
    if args:
        raise SentinelError("`sentinel.py %s` takes nothing after it" % verb)


def _flags(args, names):
    values, rest = {}, list(args)
    while rest:
        name, given, value = rest.pop(0).partition("=")
        if name not in names or name in values or not given and not rest:
            raise SentinelError('write it as: sentinel.py note --when "…" --do "…"')
        values[name] = value if given else rest.pop(0)
    if set(values) != set(names):
        raise SentinelError('write it as: sentinel.py note --when "…" --do "…"')
    return [values[n] for n in names]


def _trust(args, policy, terminal):
    folder = os.path.realpath(os.path.expanduser(args[0]) if args else policy.root)
    if len(args) > 1 or not os.path.isdir(folder) or is_within(policy.user_home, folder):
        raise SentinelError("name one project folder")
    if clean(folder, 1000) != folder:
        raise SentinelError("the name of this folder cannot be shown to a person as it is; rename it first")
    new = Policy(folder, policy.script_dir, policy.user_home, trusted=True)
    if new.root != folder:
        raise SentinelError("%s lies inside a project; trust that one: %s" % (folder, clean(new.root, 1000)))
    if Policy(folder, policy.script_dir, policy.user_home).trusted:
        raise SentinelError("%s is trusted already" % folder)
    if new.broken:
        raise SentinelError("its policy cannot be used: %s" % clean(new.broken, 200))
    learned, floor = load(new, Store(new))
    floor.accept()
    lines = ["policy.toml: " + difference(*w) for w in new.brings()] + \
            ["learned.jsonl: " + records.describe(r) for r in learned.records.values() if records.loosens(r)]
    text = "Obey %s/.sentinel/ in full on this machine, and let its rules change with that folder's files once you accept each change. " % folder
    text += "It loosens now: " + listed(lines, "sentinel.py trust " + folder, terminal) if lines else "It loosens nothing now"

    def do(_):
        with floor.store.lock():
            floor.untold = False                     # the question has said it all
            floor.save()
        store = Store(policy)
        store.folder(policy.home)
        path = os.path.join(policy.home, "trusted")
        try:
            known = [x for x in read_file(path, 1_000_000).decode("utf-8").splitlines() if x.strip()]
        except FileNotFoundError:
            known = []
        atomic_write(path, "".join(x + "\n" for x in dict.fromkeys(known + [folder])))
    return Plan(text, [folder, lines], do)
