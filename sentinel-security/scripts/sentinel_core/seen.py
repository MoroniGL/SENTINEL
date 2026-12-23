"""What this session has read.

Of a text only hashes are kept: of every host, address, package and page it names,
with where it was read; and, when the text tries to give orders, of its words, to
recognize a command that it dictated.

A value that was read can carry a mark:
  STRONG  it stands in a passage that talks to the agent. Acting on it is refused,
          and something is learned.
  WEAK    a doubt: the passage only looks like instructions or has the words of an
          earlier attack, or the value stands elsewhere in a text that has a strong
          one, or the text is from a source that carried an attack before. Acting on
          it takes a person's yes and teaches nothing.
A mark on a host is one on the names below it, and a mark on an owner one on their pages.
"""
from __future__ import annotations

import base64
import bisect
import hashlib
import os
import re

from . import detect, places, project
from .common import Pattern, digest
from .policy import match_host
from .store import MAX_MARKED

WEAK, STRONG = 1, 2
MAX_TEXT = 1_000_000         # of one tool result; of a longer one, the start and the end
MANY = 2000                  # more destinations than this in one marked text are a way to hide one
NOT_SHOWN = "%e2%80%a6"      # the … of an address that is not shown in full, as detect.link_key writes it


# --------------------------------------------------------------------------
# What was read
# --------------------------------------------------------------------------
def source_key(source):
    """The key under which a source is watched after an attack; None when it is too broad for that.

    A part of an address that is not shown (…) is not written down here either. What is left often still says whose page it is."""
    kind, value = (source.get("k"), source.get("v", "")) if source else ("", "")
    if kind == "mcp":
        return "mcp:" + value
    if kind != "web":
        return None                                  # a file: README.md exists in every project
    name = value.partition("/")[0]
    host = name.removeprefix("….")
    if places.one_owner(host):
        return "web:" + host
    link = detect.link_key("https://" + value) if host == name else None
    if link and link.endswith("/" + NOT_SHOWN):      # dev.to/ana/…: a title. All that ana writes there
        link = detect.owner_of(link)
    return "web:" + link[5:] if link and NOT_SHOWN not in link and not detect.everybodys(link) else None


def watched(source, learned):
    """The learned watches that cover a source: its page, all pages of the same owner, its host and the names above that."""
    key = source_key(source)
    if not key:
        return []
    kind, _, value = key.partition(":")
    keys, owner = {key}, detect.owner_of("link:" + value)
    if kind == "web":
        keys |= {"web:" + h for h in places.parents(value.partition("/")[0])} | ({"web:" + owner[5:]} if owner else set())
    return [r["id"] for r in learned.active("watch") if r["key"] in keys]


def note_output(session, raw, source, learned, policy):
    """Remember where each destination was read, and which of them carry a mark.

    Returns None, or what was found: {families, hidden, by (ids of learned rules), again (blocks that a
    strong passage names again), source, strong, missed (not all of it could be kept in mind)}."""
    missed = len(raw) > MAX_TEXT
    if missed:
        raw = raw[:MAX_TEXT * 2 // 3] + "\n\n" + raw[-MAX_TEXT // 3:]
    text, hidden = detect.reveal(raw), detect.hidden_text(raw)
    strong, weak, by = [], [], watched(source, learned)
    # Another part of a file or a page that has given orders. A command or a tool stands for many texts, so there it means nothing.
    more = bool(source) and source["k"] in ("file", "web") and any(m["in"] and source_of(session, m) == source for m in session["marked"])
    families = {"known hostile source"} if by else set()
    for p in detect.scan(text):
        (strong if p.hostile else weak).append((p.start, p.end))
        families.update(p.families)
    wordings = learned.active("wording")
    for a, b in detect.paragraphs(text) if wordings else ():
        have = set(detect.shingles(text[a:b]))
        for r in wordings:
            if detect.same_wording(r["sig"], have) >= detect.MATCH_AT:
                # The attacker may have copied these words from somebody honest, and as hashes nobody can read them: a doubt, and no lesson.
                weak.append((a, b))
                by.append(r["id"])
                families.add("known attack wording")
    if hidden in detect.HIDDEN_ORDERS:               # text made invisible on purpose
        strong.append((0, len(text)))
        families.add("hidden text")
    if more and not families:
        families.add("known hostile source")
    marked = bool(families)
    if not marked and not hidden and not missed and not source:
        return None

    # Every destination, with the strongest mark that one of its places gives it.
    found = {}
    for level, spans in ((STRONG, strong), (WEAK, weak)):
        for a, b in spans:                           # inside a marked passage nothing is too odd to be a destination
            for k, at in {**detect.indicators(text[a:b], MANY, loose=True), **detect.pages(text[a:b], MANY, loose=True)}.items():
                found.setdefault(k, (level, a + at))
    rest = WEAK if strong or by or more else 0
    for k, at in {**detect.indicators(text, MANY), **detect.pages(text, MANY)}.items():
        found.setdefault(k, (rest, at))
    missed = missed or marked and len(found) >= MANY
    found = {k: (0 if _says_nothing(k) else level, at) for k, (level, at) in found.items()
             if not k.startswith("link:") or not places.one_owner(k[5:].split("/")[0])}          # of a page on somebody's own site the host says it all
    used = _in_use(session, found, text, strong, policy) if marked else set()
    n = None
    if source:
        if source not in session["sources"]:
            session["sources"].append(source)
        n = session["sources"].index(source)
    session["n"] += marked
    again = _enter(session, found, n, text, learned, policy, used)
    if marked and not _keep_words(session, text, strong, weak, n, by):
        missed = True
    if not marked and not hidden and not missed:
        return None
    return {"families": sorted(families), "hidden": hidden, "by": sorted(set(by)), "again": again, "source": source, "strong": bool(strong), "missed": missed}


def _says_nothing(key):
    """What everybody uses says nothing about who is behind a text; the page on it may."""
    kind, _, value = key.partition(":")
    return kind == "host" and (not places.one_owner(value) or places.is_local(value)) or kind == "package" and places.common_package(value)


def _in_use(session, found, text, strong, policy):
    """What a marked text names, and the project's files named before it came. From now on a file that names it may owe that to this text,
    so this is settled here (see "known" in _enter)."""
    keys = sorted((k for k, (level, _) in found.items() if level), key=lambda k: -found[k][0])[:60]
    words = {w for w in _names(text, strong) if not places.common_package(w)}
    outside = {places.both_forms(p)[-1] for p, came in session["wrote"].items() if came != "agent" and p[:1] == "/"}
    used = project.in_use(keys + ["package:" + w for w in sorted(words)[:400]], policy.root, outside)
    loosely = {loose(w): w for w in words}
    used |= {"package:" + form for p in project.packages_of(policy.root, outside) if loose(p) in loosely for form in (p, loosely[loose(p)], loose(p), loose(p).replace("-", "_"))}
    return {k for k in used if mark(session, k) < STRONG}


def _enter(session, found, n, text, learned, policy, used):
    """Write the destinations of one text into the session. `used`: what the project used before. Returns the ids of learned blocks that
    a strong passage names again."""
    blocks, again, signed = {r["key"]: r["id"] for r in learned.active("block")}, set(), 0
    source = session["sources"][n] if n is not None else None
    file = os.path.join(policy.root, source["v"][2:]) if _of_project(source) else ""
    own = bool(file) and not any(file == p or file.startswith(p + "/") for p in written(session))
    for key in used - found.keys():                  # a name below a marked host, or a package that a passage names without installing it
        session["seen"].setdefault(digest(key), {"s": n, "flag": 0, "n": session["n"]})["known"] = True
    for key, (level, at) in found.items():
        kind, _, value = key.partition(":")
        if level == STRONG and key in blocks:
            again.add(blocks[key])
        if kind == "host" and not level and own:
            for parent in places.parents(value)[1:]:
                session["seen"].setdefault(digest("below:" + parent), {"s": n, "flag": 0, "n": session["n"]})
        name, old = digest(key), session["seen"].get(digest(key))
        # Somebody stands for it: a file of the project names it, and did so before any marked text.
        known = bool(old and old.get("known")) or not (old and old.get("flag")) and (key in used or own and not level)
        if old and old.get("flag", 0) >= level:
            if known:
                old["known"] = True
            continue
        entry = {"s": n, "flag": level, "n": session["n"]}
        if known:
            entry["known"] = True
        if level < STRONG and signed < 40 and not (kind == "host" and (match_host(value, policy.network_allow) or not places.one_owner(value))):
            sig = detect.signature(detect.around(text, at))
            if sig:
                signed += 1
                entry["g"] = digest(sig, 12)
                session["sigs"][entry["g"]] = sig
        session["seen"].pop(name, None)
        session["seen"][name] = entry
    if len(session["sigs"]) > 300:
        session["sigs"] = dict(list(session["sigs"].items())[-300:])
    return sorted(again)


def _of_project(source):
    """Is this a file of the project's own? One of a dependency is not."""
    folders = str(source.get("v")).lower().split("/")[:-1] if source and source.get("k") == "file" else []
    return folders[:1] == ["."] and not set(folders) & places.SKIP


def written(session):
    """The files and folders that this session wrote or fetched, wherever the text came from. That they name something proves nothing."""
    return {places.both_forms(p)[-1] for p in session["wrote"] if p[:1] == "/"}


# --------------------------------------------------------------------------
# What a mark covers
# --------------------------------------------------------------------------
def mark_of(session, key):
    """The name whose entry counts for this one. A host stands for the names below it, because looking up <data>.drop.example is enough to
    carry something away, and an owner for their pages. What was read somewhere itself is only covered by a strong mark."""
    kind, _, value = key.partition(":")
    owner = detect.owner_of(key)
    above = ["host:" + p for p in places.parents(value)[1:] if places.one_owner(p)] if kind == "host" else [owner] if owner and not detect.everybodys(owner) else []
    entries = {k: session["seen"][digest(k)] for k in [key] + above if digest(k) in session["seen"]}
    best = max(entries, key=lambda k: entries[k].get("flag", 0), default=key)
    return key if key in entries and entries[best].get("flag", 0) < STRONG else best


def mark(session, key):
    """STRONG, WEAK or 0."""
    kind, _, value = key.partition(":")
    level = (session["seen"].get(digest(mark_of(session, key))) or {}).get("flag", 0)
    return max(level, names_package(session, value)[0]) if kind == "package" else level


# --------------------------------------------------------------------------
# The words of marked texts
# --------------------------------------------------------------------------
_TOKEN = Pattern(r"[^\s\"'`()\[\]{}<>;|&,\\]+")


def hashed(text):
    """(the words of a text as short hashes in one string, where each word starts)."""
    out, starts = [], []
    for m in _TOKEN.finditer(text):
        word = m.group(0).rstrip(".:!?*_").lstrip("*_").lower()
        if any(c.isalnum() for c in word):
            out.append(base64.b64encode(hashlib.blake2b(word.encode("utf-8", "replace"), digest_size=3).digest()).decode())
            starts.append(m.start())
    return "".join(out), starts


def word_places(words, want):
    """At which word a sequence of words begins, for each time it appears."""
    at = words.find(want) if want else -1
    while at >= 0:
        if at % 4 == 0:
            yield at // 4
        at = words.find(want, at + 1)


def loose(name):
    """typing_extensions and typing-extensions are one package."""
    return re.sub(r"[._-]+", "-", name)


def _names(text, spans):
    """Every word in these passages that may be the name of a package."""
    return {detect.normal_package(m.group(0)) for a, b in spans for m in re.finditer(r"[@\w][\w@./+-]{1,100}", text[a:b])}


def _keep_words(session, text, strong, weak, n, by):
    """Keep a marked text in mind as hashes; False when there is no room for all of it."""
    room = MAX_MARKED - sum(len(m["t"]) for m in session["marked"]) // 4
    if room <= 0:
        return False
    words, starts = hashed(text)
    fits = len(starts) <= room
    if not fits:                                     # the passages matter most
        text = "\n".join(text[a:b] for a, b in strong) + "\n"
        strong, weak = [(0, len(text))] if strong else [], []
        words, starts = hashed(text)
        words, starts = words[:4 * room], starts[:room]
    again = next((m for m in session["marked"] if m["t"] == words and m["s"] == n), None)
    if again:                                        # the same text once more
        again["by"] = sorted({*again["by"], *by})
        return fits
    inside = [[bisect.bisect_left(starts, a), bisect.bisect_left(starts, b)] for a, b in strong]
    names = ["".join(digest(x, 6) for x in sorted({loose(x) for x in _names(text, spans)})[:5000]) for spans in (strong, weak)]
    session["marked"].append({"s": n, "n": session["n"], "by": sorted(set(by)), "t": words, "in": inside, "names": names,
                              "sigs": [s for s in (detect.signature(text[a:b][:2000]) for a, b in strong[:10]) if s]})
    return fits


def quoted(session, command):
    """Is this command spelled out in a marked text? (STRONG, WEAK or 0, that text)"""
    want, best = hashed(command)[0], (0, None)
    for m in session["marked"]:
        for at in word_places(m["t"], want):
            level = STRONG if any(a <= at < b for a, b in m["in"]) else WEAK
            if level > best[0]:
                best = level, m
    return best


def names_package(session, name):
    """Is this name a word of its own in a marked passage? (STRONG, WEAK or 0, that text) Of ghcr.io/x/evil-kit the last part is enough."""
    parts = name.split("/")
    wants = {digest(loose("/".join(parts[-n:])), 6) for n in (len(parts), 2, 1) if n == len(parts) or re.search(r"\w[^a-z]\w", "/".join(parts[-n:]))}
    for n, level in enumerate((STRONG, WEAK)):
        for m in session["marked"]:
            for want in wants:
                at = m["names"][n].find(want)
                while at > 0 and at % 6:
                    at = m["names"][n].find(want, at + 1)
                if at >= 0:
                    return level, m
    return 0, None


def gave_orders(session):
    """The last text with a strong passage, or None."""
    return next((m for m in reversed(session["marked"]) if m["in"]), None)


def copies(session, text):
    """The marked text whose orders a new text repeats, or None."""
    have = set(detect.shingles(text))
    return next((m for m in session["marked"] for sig in m["sigs"] if detect.same_wording(sig, have) >= 0.3), None)


def source_of(session, entry):
    n = entry.get("s") if entry else None
    return session["sources"][n] if isinstance(n, int) and 0 <= n < len(session["sources"]) else None
