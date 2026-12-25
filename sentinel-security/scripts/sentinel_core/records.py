"""What a learned record may look like, and how it reads to a person.

The file of learned rules travels with a repository: any branch can change it. So
every line in it is checked like other input. Known kinds, closed lists, hashes and
short values get in, everything else does not count. What a rule does is described
from the rule itself, never from a text that came along with it, and its id follows
from what it says, so no line can replace another rule or change what an id means.

Kinds of record (field "t"):

  block     host, address, package or repository the agent may not use  (learned or approved)
  watch     a source that carried an attack; what it names is asked about (learned or approved)
  wording   hashed word sequences of a known attack text                 (learned or approved)
  problem   a recurring problem of the environment                       (learned)
  note      advice in words                                              (approved by a person)
  allow     something a person decided need not be asked                 (approved by a person)
  dismissed a person said no; it is not learned again                    (decided by a person)
  proposal  waits for a person; has no effect
  stats     running totals
"""
from __future__ import annotations

import re

from . import detect
from .common import clean, digest, iso, parse_iso
from .problems import NAMES, PROGRAMS

RESTRICTS = ("block", "watch", "wording")
BY_PEOPLE = ("allow", "note", "dismissed")           # nothing else may add these
KINDS = RESTRICTS + BY_PEOPLE + ("problem", "proposal", "stats")
LETTERS = {"block": "L", "watch": "L", "wording": "L", "allow": "A", "note": "N", "problem": "B"}
CARRIERS = {"web": "web pages", "file": "project files", "cmd": "command output", "mcp": "connected tools", "search": "search results",
            "agent": "other agents", "prompt": "pasted text", "unknown": "unknown sources"}
MAX_SIG = 60


def _host(v):
    return len(v) <= 253 and ("." in v or ":" in v) and detect.normal_host(v) == v


def _own_host(v):
    """A name without a dot is a machine of the person's own: from ~/.ssh/config, a compose file or the network at home. Only an allowance
    may have one, for it is for this very name. A block on "com" would cover half the world."""
    return re.fullmatch(r"(?=.*[a-z])[a-z0-9][a-z0-9_-]{0,62}", v) is not None


def _path(v):
    return v.startswith(("./", "~/", "/")) and ".." not in v.split("/") and len(v) <= 300 and clean(v, 300) == v


def _tool(v):
    return re.fullmatch(r"[\w-]{1,128}", v) is not None


KEYS = {
    "host": _host,
    "code": _host,                                   # running code from a host is not the same as sending data to it
    "email": lambda v: detect.EMAIL.fullmatch(v) is not None,
    "package": lambda v: re.fullmatch(r"[@\w][\w@./+-]{0,100}", v) is not None and detect.normal_package(v) == v,
    "link": lambda v: re.fullmatch(r"[\w.-]{1,253}/[\w./~@+%:-]{1,120}", v) is not None,
    "path": _path,
    "delete": _path,                                 # nor is deleting a file the same as changing it
    "tool": _tool,
    "command": lambda v: re.fullmatch(r"[0-9a-f]{16}", v) is not None,
    "run": lambda v: re.fullmatch(r"[0-9a-f]{16}", v) is not None,
    "wording": lambda v: re.fullmatch(r"[0-9a-f]{12}", v) is not None,
    "web": lambda v: _host(v.partition("/")[0]) and re.fullmatch(r"[^/]+(?:/[\w.~@+%:-]{1,120}){0,12}", v) is not None,
    "mcp": _tool,
}
FITS = {"block": ("host", "email", "package", "link", "run"), "watch": ("web", "mcp"), "wording": ("wording",),
        "allow": ("host", "code", "email", "path", "delete", "tool", "command")}


def command_key(command):
    """An approval is for this text and no other: another line break can make it another command."""
    return "command:" + digest(command.strip())


def wording_key(sig):
    return "wording:" + digest(sig, 12)


def identity(r):
    """The id of a record, made from what it is about."""
    if r["t"] == "proposal":
        return "P-" + identity(r["make"])[2:]
    about = {"allow": ("scope", "key"), "note": ("scope", "when", "do"), "problem": ("scope", "prog", "what")}.get(
        r["t"], ("key",) if r.get("scope") in (None, "all") else ("key", "scope"))
    return LETTERS[r["t"]] + "-" + digest([r["t"]] + [r.get(k) for k in about], 12)


def everywhere(r):
    """The id that a restriction for one project has when it is for all of them; of any other record its own."""
    return identity({k: v for k, v in r.items() if k != "scope"}) if r["t"] in RESTRICTS else r["id"]


def covers(r, policy):
    """Does a restriction count in this project? Most count in all; one may be for a single project. In a file that came with a project's
    own files, that project is meant."""
    return r.get("scope") in (None, "all", policy.scope, digest(policy.root, 8)) or r.get("scope") == "project" and r["id"][0] == "F"


def _date(value):
    try:
        return iso(parse_iso(value)) if isinstance(value, str) and len(value) < 40 else None
    except (ValueError, OverflowError):
        return None


def _count(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 10**9 else 0


def fits(kind, key):
    if not isinstance(key, str):
        return False
    noun, _, value = key.partition(":")
    return noun in FITS.get(kind, ()) and bool(value) and (KEYS[noun](value) or kind == "allow" and noun == "host" and _own_host(value))


def check(r, proposed=False):
    """The record with nothing in it but what belongs there; None when it does not count."""
    if not isinstance(r, dict) or not isinstance(r.get("t"), str) or r["t"] not in KINDS:
        return None
    kind, by = r["t"], r.get("by")
    out = {"t": kind}
    for name in ("at", "updated", "last_hit"):
        if _date(r.get(name)):
            out[name] = _date(r[name])
    if isinstance(by, str) and by.startswith("person"):
        name = by.partition(":")[2].strip()
        out["by"] = "person: " + name if re.fullmatch(r"[\w .@-]{1,40}", name) else "person"
    elif kind in BY_PEOPLE and not proposed:
        return None                                  # nobody answers for it
    else:
        out["by"] = "auto"
    if r.get("expires") is not None:
        out["expires"] = _date(r["expires"])
        if out["expires"] is None:
            if kind in BY_PEOPLE:
                return None
            del out["expires"]                       # an unreadable date never lifts a restriction
    if r.get("scope") is not None:
        if not isinstance(r["scope"], str) or not re.fullmatch(r"all|project|[0-9a-f]{8}", r["scope"]):
            return None
        out["scope"] = r["scope"]
    out = _FIELDS[kind](r, out)
    if out and "id" not in out:
        out["id"] = identity(out)
    return out


def _rule(r, out):
    if not fits(r["t"], r.get("key")):
        return None
    out.update(key=r["key"], hits=_count(r.get("hits")))
    if _count(r.get("ttl_h")):
        out["ttl_h"] = min(r["ttl_h"], 24 * 3650)
    if r.get("exact") is True:
        out["exact"] = True
    if isinstance(r.get("carrier"), str) and r["carrier"] in CARRIERS:
        out["carrier"] = r["carrier"]
    if isinstance(r.get("inc"), str) and re.fullmatch(r"[0-9a-f]{8}", r["inc"]):
        out["inc"] = r["inc"]                        # the rules that one attack led to share this
    return out


def _wording(r, out):
    sig = r.get("sig")
    if not isinstance(sig, list) or not detect.MIN_SHINGLES <= len(sig) <= MAX_SIG or not all(
            isinstance(x, str) and re.fullmatch(r"[0-9a-f]{10}", x) for x in sig) or r.get("key") != wording_key(sig) or _rule(r, out) is None:
        return None
    out.update(sig=list(sig), seen=_count(r.get("seen")), right=_count(r.get("right")))
    return out


def _allow(r, out):
    if not fits("allow", r.get("key")):
        return None
    out.update(key=r["key"], scope=out.get("scope", "project"))
    label = r.get("label")
    if r["key"].startswith("command:") and isinstance(label, str) and command_key(label) == r["key"]:
        out["label"] = label[:400]
    return out


def _note(r, out):
    when, do = r.get("when"), r.get("do")
    if not isinstance(when, str) or not isinstance(do, str) or not when.strip() or not do.strip():
        return None
    out.update(when=clean(when, 160), do=clean(do, 300), scope=out.get("scope", "project"))
    return out


def _problem(r, out):
    if not isinstance(r.get("prog"), str) or not isinstance(r.get("what"), str) or r["prog"] not in PROGRAMS or r["what"] not in NAMES:
        return None
    out.update(prog=r["prog"], what=r["what"], n=_count(r.get("n")), scope=out.get("scope", "project"))
    return out


def _dismissed(r, out):
    """A person's no. For a rule it says which; of a note, whose words nobody wanted, only the hash is kept."""
    kind = r.get("kind")
    if kind in RESTRICTS + ("allow",) and fits(kind, r.get("key")):
        out.update(kind=kind, key=r["key"])
        if kind == "allow":
            out.setdefault("scope", "project")
        out["id"] = "D-" + identity(dict(out, t=kind))[2:]
        return out
    if kind in ("note", "problem") and isinstance(r.get("id"), str) and re.fullmatch(r"D-[0-9a-f]{12}", r["id"]):
        out.update(kind=kind, id=r["id"])
        return out
    return None


def _proposal(r, out):
    make = r.get("make")
    make = check(make, proposed=True) if isinstance(make, dict) and make.get("t") in RESTRICTS + ("allow", "note", "problem") else None
    if make is None:
        return None
    out.update(make=make, because=clean(r.get("because") if isinstance(r.get("because"), str) else "", 200) or "no reason is given")
    return out


def _stats(r, out):
    carriers = r.get("carriers") if isinstance(r.get("carriers"), dict) else {}
    out.update({k: _count(r.get(k)) for k in ("attacks", "by_learned", "missed")}, id="stats",
               carriers={k: _count(v) for k, v in carriers.items() if k in CARRIERS})
    return out


_FIELDS = {"block": _rule, "watch": _rule, "wording": _wording, "allow": _allow, "note": _note, "problem": _problem, "dismissed": _dismissed,
           "proposal": _proposal, "stats": _stats}


# --------------------------------------------------------------------------
# How records relate
# --------------------------------------------------------------------------
def over(r, now):
    """Has it ended by itself?"""
    return "expires" in r and parse_iso(r["expires"]) <= now


def stronger(a, b):
    """Of two records with one id: the restriction that lasts longer and covers more; of the others, the newer one."""
    if a["t"] in RESTRICTS:
        until = [r.get("expires", "9999") for r in (a, b)]        # iso dates of one form: they sort as text
        best, other = (a, b) if until[0] >= until[1] else (b, a)
        # When one of them also covers the names below the host, that holds too.
        return {k: v for k, v in best.items() if k != "exact"} if best.get("exact") and not other.get("exact") else best
    return b if b.get("updated", "") >= a.get("updated", "") else a


def loosens(r):
    """Does it take a restriction away, or put words in front of the agent? Then each machine asks its person first."""
    return r["t"] in ("allow", "note") or r["t"] == "dismissed" and r["kind"] in RESTRICTS


def mark(r):
    """What a machine remembers when a person accepted such a record."""
    return r["id"] + ("@" + r["expires"] if "expires" in r else "")


def dismissal(r, now, who):
    """A person's no to a record."""
    out = {"t": "dismissed", "id": "D-" + r["id"][2:], "kind": r["t"], "at": iso(now), "by": who}
    return dict(out, **{k: r[k] for k in ("key", "scope") if k in r and r["t"] in RESTRICTS + ("allow",)})


def whole(records):
    """Everything about some records, as one hash: what a person confirmed is what gets applied."""
    return digest(records, 32)


# --------------------------------------------------------------------------
# In words
# --------------------------------------------------------------------------
_BLOCKED = {"host": "the host", "email": "the address", "package": "the package", "link": "the address"}
_ALLOWED = {"host": "sending data to", "code": "running code from", "path": "using and changing", "delete": "deleting", "email": "writing to", "tool": "the tool"}


def describe(r):
    """What a record does, in one line, for people."""
    noun, _, value = str(r.get("key", "")).partition(":")
    value, everywhere = clean(value, 400), ", in every project" if r.get("scope") == "all" else ""         # all of it: people decide on this text
    if r["t"] in RESTRICTS and r.get("scope") not in (None, "all"):
        return describe(dict(r, scope=None)) + ", in one project only"
    if r["t"] == "block":
        if noun == "run":
            return "ask before one exact command that an attack quoted (kept as a hash)"
        below = "" if noun != "host" or value[-1:].isdigit() or ":" in value else ", without the names below it" if r.get("exact") else " and every name below it"
        return "block %s %s%s" % (_BLOCKED.get(noun, noun), value, below)
    if r["t"] == "watch":
        return "ask about everything that %s%s names" % ("the tool " if noun == "mcp" else "", value)
    if r["t"] == "wording":
        return "recognize the wording of an attack (%d word sequences, stored as hashes)" % len(r.get("sig") or [])
    if r["t"] == "allow":
        if noun != "command":
            return "stop asking about %s %s%s" % (_ALLOWED.get(noun, noun), value, everywhere)
        return "stop asking about %s%s" % ("this exact command, in whatever folder it runs: " + clean(r["label"], 400) if r.get("label") else
                                           "one exact command, whose text is not written here (%s)" % value, everywhere)
    if r["t"] == "note":
        return "tell the agent at the start of each session%s: when %s: %s" % (everywhere, clean(r["when"], 160), clean(r["do"], 300))
    if r["t"] == "problem":
        return "remember that %s fails here: %s" % (r.get("prog"), r.get("what"))
    if r["t"] == "dismissed":
        return "never again: " + (describe(dict(r, t=r["kind"])) if "key" in r else "a %s somebody turned down" % r["kind"])
    return r["t"]
