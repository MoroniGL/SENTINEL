"""Files: the learned layer, the session state and the journal.

  ~/.sentinel/                  yours, on this machine
      policy.toml, trusted      written by a person, only read here
      learned.jsonl             what was learned in projects that are not trusted
      local/                    the state that goes with it, and
          STOP                  the kill switch, for everything on this machine
          alive/                when a hook last ran, for each project
      projects/<name>/          the state of a trusted project
  <project>/.sentinel/          of a trusted project: policy.toml and learned.jsonl, safe to commit and to merge

A state folder holds:
      journal.jsonl             hash-chained record of everything blocked or asked
      sessions/<id>.json        what each session has read, asked and tried
      sessions/<id>.missed      this session has met something that nobody could check
      tally.json                approvals and failures counted so far
      floor.json                what this machine has accepted, see floor

None of it lies inside a project, where a branch could bring a forged copy.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import re
import tempfile
import time

from . import records
from .common import SentinelError, digest, iso, read_file, utcnow

try:
    import fcntl
except ImportError:          # Windows: no advisory lock
    fcntl = None

SESSION_DAYS = 30
KEEP_EXPIRED = dt.timedelta(days=90)     # an ended rule leaves the file later, so that sessions do not keep changing it
OWN_BYTES, STRANGER_BYTES, STRANGER_RECORDS = 2_000_000, 500_000, 1000
JOURNAL_BYTES = 20_000_000   # of the journal, the newest part that is looked at
STATE_BYTES = 20_000_000
MAX_SEEN = 3000              # indicators remembered per session
MAX_MARKED = 60_000          # words of marked texts remembered per session
MAX_JOURNAL_PER_SESSION = 500              # after that only what is serious, up to
MAX_SERIOUS_PER_SESSION = 5000


def atomic_write(path, text, mode=0o600):
    """Replace a file in one step, so a reader never sees half of it."""
    data = text if isinstance(text, bytes) else text.encode("utf-8", "replace")
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def read_json(path):
    """The object in one of our own state files; None when there is none, or none that can be used."""
    try:
        value = json.loads(read_file(path, STATE_BYTES))
    except (OSError, ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def blank_session():
    """What is remembered about one session. Of texts from outside only names and hashes are kept."""
    return {"n": 0,             # counts prompts and marked texts, to know which came first
            "named": {},        # hash of what the person asked for -> when: hosts, addresses, packages, commands
            "said": [],         # the words of those requests, as hashes: {"n", "t"}
            "seen": {},         # hash of "host:x" -> {"s": index in sources, "flag": 0, 1 or 2 (see seen), "n": when, "known", "g": wording}
            "sources": [],      # {"k": kind, "v": which}
            "marked": [],       # texts that try to give orders, as hashes, see seen
            "sigs": {},         # wording around the destinations that were seen
            "wrote": {},        # path -> "agent" or "net:host"; for a folder, all that is in it
            "leaves": {},       # tool_use_id -> what that call will leave behind, see origins
            "asks": {},         # tool_use_id -> what a person is being asked
            "yes": [],          # questions that a person's yes settled until the session ends
            "last": {},         # the last call and how many times in a row it was made
            "fails": {},        # call -> [failures since something changed, when it last failed]
            "trouble": {},      # program -> failures since it last worked
            "done": [],         # incidents already learned from, notices already given
            "ids": [],          # calls already counted: two installed gateways may both be asked
            "tell": "",         # what the person has to hear at the next event
            "settings": {},     # what the hook settings looked like when the session started
            "calls": 0,         # calls checked
            "events": 0}        # journal entries written


def stand_in_line(fd, wait):
    """Wait for the lock where the system serves everybody in turn. Whoever only looked in again and again could be passed by for seconds
    on a busy machine. The one who stands there has a descriptor of their own: on a Mac, closing one waits for whoever still wants a
    lock through it, and so the time limit would be none."""
    import threading                         # it is hardly ever needed
    ours, own = threading.Event(), os.dup(fd)

    def stand():
        with contextlib.suppress(OSError):
            fcntl.flock(own, fcntl.LOCK_EX)
            ours.set()
        os.close(own)                        # the lock lasts as long as `fd` is open; when nobody waits any more, it ends here

    threading.Thread(target=stand, daemon=True).start()
    if not ours.wait(wait):
        raise TimeoutError("another SENTINEL process holds the lock")


class Store:
    """The state folder for one policy. Every write happens inside `with store.lock():`."""

    def __init__(self, policy):
        self.home, self.state, self.root, self.scope = policy.home, policy.state, policy.root, policy.scope
        name = re.sub(r"[^\w.-]+", "_", os.path.basename(self.root))[:40]
        self.local = os.path.join(self.home, "local") if self.state == self.home else \
            os.path.join(self.home, "projects", "%s-%s" % (name, digest(self.root, 12)))
        self.sessions = os.path.join(self.local, "sessions")
        self.learned_path = os.path.join(self.state, "learned.jsonl")
        self.journal_path = os.path.join(self.local, "journal.jsonl")
        self.tally_path = os.path.join(self.local, "tally.json")
        self.floor_path = os.path.join(self.local, "floor.json")
        self.stop_path = os.path.join(self.home, "local", "STOP")
        self.alive_path = os.path.join(self.home, "local", "alive", digest(self.root))

    def folder(self, path):
        """Make a folder of ours, and the ones above it, readable by their owner only."""
        if path != self.home:
            self.folder(os.path.dirname(path))
        if not os.path.isdir(path):
            os.makedirs(path, mode=0o700, exist_ok=True)

    @contextlib.contextmanager
    def lock(self, wait=5.0):
        """Exclusive access. Raises TimeoutError rather than waiting for ever."""
        self.folder(self.sessions)
        fd = os.open(os.path.join(self.local, ".lock"), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if fcntl:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    stand_in_line(fd, wait)
            yield
        finally:
            os.close(fd)     # closing the descriptor releases the lock

    # -- kill switch, sign of life -----------------------------------------
    def stopped(self):
        return os.path.lexists(self.stop_path)

    def stop(self, line):
        self.folder(os.path.dirname(self.stop_path))
        atomic_write(self.stop_path, line + "\n")

    def alive(self):
        """Leave the time at which a hook ran for this project."""
        self.folder(os.path.dirname(self.alive_path))
        with open(self.alive_path, "w"):
            os.utime(self.alive_path)

    def last_run(self):
        try:
            return dt.datetime.fromtimestamp(os.stat(self.alive_path).st_mtime, dt.timezone.utc)
        except OSError:
            return None

    # -- journal -----------------------------------------------------------
    def journal(self, event):
        """Append one event; each line carries the hash of the line before it."""
        fd = os.open(self.journal_path, os.O_RDWR | os.O_CREAT, 0o600)
        with os.fdopen(fd, "r+b") as fh:
            size = fh.seek(0, os.SEEK_END)
            fh.seek(max(0, size - 65536))
            tail = fh.read()
            lines = [x for x in tail.split(b"\n") if x.strip()]
            event = dict(event, prev=digest(lines[-1]) if lines else "0" * 16)
            line = json.dumps(event, ensure_ascii=False, sort_keys=True).encode("utf-8", "replace")
            cut = b"\n" if tail and not tail.endswith(b"\n") else b""      # a full disk or a crash left half a line
            fh.write(cut + line + b"\n")
        return event

    def _journal_lines(self):
        """The newest part of the journal, line by line, and whether it is the whole of it."""
        try:
            with open(self.journal_path, "rb") as fh:
                size = fh.seek(0, os.SEEK_END)
                fh.seek(max(0, size - JOURNAL_BYTES))
                data = fh.read()
        except FileNotFoundError:
            return [], True
        lines = data.split(b"\n")
        return (lines, True) if size <= JOURNAL_BYTES else (lines[1:], False)

    def events(self):
        return [e for e in (_entry(line) for line in self._journal_lines()[0]) if e]

    def verify(self):
        """'ok …', or where the chain breaks. Shows careless edits; it cannot stop
        someone who may rewrite the whole file."""
        lines, whole = self._journal_lines()
        prev, half = "0" * 16 if whole else None, 0
        for n, line in enumerate(lines, 1):
            if not line.strip():
                continue
            entry = _entry(line)
            if entry is None and half:
                return "broken at line %d (not a journal entry)" % half
            if entry is None:
                half = n                 # a line cut off by a crash; the next one vouches for what is left of it
            else:
                if half and entry.get("prev") != prev:
                    return "broken at line %d (not a journal entry)" % half
                if prev is not None and entry.get("prev") != prev:
                    return "broken at line %d (edited, deleted or reordered)" % n
                half = 0
            prev = digest(line)
        return "ok" + (", the last line is cut off" if half else "") + ("" if whole else ", looking at the newest part only")

    # -- learned rules -----------------------------------------------------
    def save_learned(self, learned):
        """Write the learned rules back. In a project they are committed, so branches that both learned something have to merge."""
        if self.state != self.home:
            if os.path.islink(self.state):
                raise SentinelError("%s is a link, and SENTINEL writes nothing through it" % self.state)
            os.makedirs(self.state, exist_ok=True)
            attributes = os.path.join(self.state, ".gitattributes")
            if not os.path.lexists(attributes):
                atomic_write(attributes, "learned.jsonl merge=union\n", 0o644)
        learned.save()

    # -- counters ----------------------------------------------------------
    def tally(self):
        return {k: v for k, v in (read_json(self.tally_path) or {}).items() if isinstance(v, dict)}

    def save_tally(self, tally):
        if len(tally) > 2000:       # keep the most recent; this is a counter, not a record
            keep = sorted(tally.items(), key=lambda kv: str(kv[1].get("last", "")), reverse=True)[:1000]
            tally = dict(keep)
        atomic_write(self.tally_path, json.dumps(tally, sort_keys=True))

    # -- sessions ----------------------------------------------------------
    def session_path(self, session_id, ending=".json"):
        return os.path.join(self.sessions, digest(str(session_id), 24) + ending)

    def session(self, session_id):
        path = self.session_path(session_id)
        s = read_json(path)
        if s is None and not os.path.lexists(path):
            s = self.begun_elsewhere(session_id)
        lost = s is None and os.path.lexists(path)       # it was there, and nobody knows what it said
        if lost:
            with contextlib.suppress(OSError):
                self.miss(session_id)
        s = s or {"started": iso(utcnow())}
        for key, empty in blank_session().items():
            if not isinstance(s.get(key), type(empty)):
                s[key] = empty
        s["_path"], s["_missed"] = path, lost or os.path.lexists(self.session_path(session_id, ".missed"))
        return s

    def begun_elsewhere(self, session_id):
        """What this session knew before its project was trusted, or before another folder became the project; None when it is new."""
        folders = [os.path.join(self.home, "local", "sessions")]
        with contextlib.suppress(OSError):
            folders += [os.path.join(e.path, "sessions") for e in os.scandir(os.path.join(self.home, "projects"))]
        name = os.path.basename(self.session_path(session_id, ""))
        if any(os.path.lexists(os.path.join(f, name + ".missed")) for f in folders):
            self.miss(session_id)
        known = filter(None, (read_json(os.path.join(f, name + ".json")) for f in folders))
        return max(known, key=lambda s: str(s.get("updated")), default=None)

    def miss(self, session_id):
        """This session has met something nobody could check: from now on its unknown destinations need
        a person. Works without the lock, and as long as the disk has room for one more name."""
        self.folder(self.sessions)
        os.close(os.open(self.session_path(session_id, ".missed"), os.O_WRONLY | os.O_CREAT, 0o600))

    def save_session(self, session):
        body = {k: v for k, v in session.items() if not k.startswith("_")}
        body["updated"] = iso(utcnow())
        if len(body["seen"]) > MAX_SEEN:
            # Marked indicators stay; of the rest, first what was in use here before, then the newest.
            items = list(body["seen"].items())
            flagged = [kv for kv in items if kv[1].get("flag")]
            rest = sorted((kv for kv in items if not kv[1].get("flag")), key=lambda kv: bool(kv[1].get("known")))
            body["seen"] = dict(rest[-max(1, MAX_SEEN - len(flagged)):] + flagged)
        body["named"] = dict(list(body["named"].items())[-4000:])
        body["asks"] = dict(list(body["asks"].items())[-50:])
        body["yes"] = body["yes"][-500:]
        body["wrote"] = {path: came for net in (True, False) for path, came in [w for w in body["wrote"].items() if w[1].startswith("net:") == net][-300:]}
        body["leaves"] = dict(list(body["leaves"].items())[-20:])
        body["fails"] = dict(list(body["fails"].items())[-100:])
        body["done"] = body["done"][-300:]
        body["ids"] = body["ids"][-60:]
        atomic_write(session["_path"], json.dumps(body))

    def drop_old_sessions(self):
        limit = time.time() - SESSION_DAYS * 86400
        for folder in (self.sessions, os.path.dirname(self.alive_path)):
            with contextlib.suppress(OSError):
                for entry in os.scandir(folder):
                    if entry.is_file(follow_symlinks=False) and entry.stat(follow_symlinks=False).st_mtime < limit:
                        os.unlink(entry.path)

    def checked(self):
        """How many calls the sessions that are still remembered have made."""
        with contextlib.suppress(OSError):
            return sum(int((read_json(e.path) or {}).get("calls", 0)) for e in os.scandir(self.sessions) if e.name.endswith(".json"))
        return 0


def _entry(line):
    try:
        value = json.loads(line)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


class Learned:
    """The learned layer. `records` is what this state's own file says, by id; the kinds are in records.
    What counts of it, and what is added from elsewhere, `active` tells."""

    def __init__(self, path, stranger=False, follow=True):
        self.path, self.records, self.lines, self.trouble, self.dirty = path, {}, [], "", False
        self.accepted = set()            # marks of the loosening records that a person of this machine said yes to
        self.made = set()                # hashes of the proposals that were made on this machine
        self.kept = {}                   # rules this machine obeyed that vanished from the file, see floor
        self.others = {}                 # restrictions from another file
        try:
            data = b"" if path is None else read_file(path, STRANGER_BYTES if stranger else OWN_BYTES, follow=follow and not stranger)
        except (FileNotFoundError, NotADirectoryError):
            data = b""
        except OSError as exc:
            data, self.trouble = b"", exc.strerror or type(exc).__name__
        for n, line in enumerate(x for x in data.split(b"\n") if x.strip()):
            r = records.check(_entry(line)) if n < STRANGER_RECORDS or not stranger else None
            if r is None:
                self.lines.append(line)
            else:
                self.records[r["id"]] = records.stronger(self.records[r["id"]], r) if r["id"] in self.records else r

    @property
    def damaged(self):
        """How many lines do not count."""
        return len(self.lines) + bool(self.trouble)

    def save(self):
        """Lines that do not count stay in the file, and a file that cannot be read is left alone: both may
        be a slip that somebody can still repair."""
        if self.trouble:
            raise SentinelError("%s cannot be read (%s), so nothing new is kept" % (self.path, self.trouble))
        gone = iso(utcnow() - KEEP_EXPIRED)
        keep = [r for _, r in sorted(self.records.items()) if r["by"] != "auto" or r.get("expires", "9999") > gone]
        atomic_write(self.path, b"".join(x + b"\n" for x in self.lines + [json.dumps(r, ensure_ascii=False, sort_keys=True).encode("utf-8", "replace")
                                                                       for r in keep]), 0o644)
        self.dirty = False

    def put(self, record, accepted=False):
        """Add or replace a record, and return it as it is kept. `accepted`: a person of this machine decided it."""
        r = records.check(dict(record, updated=iso(utcnow())))
        if r is None:
            raise SentinelError("this cannot be kept as a rule")
        self.records[r["id"]] = r
        self.kept.pop(r["id"], None)
        if accepted:
            self.accepted.add(records.mark(r))
        self.dirty = True
        return r

    def drop(self, rid):
        self.dirty = True
        self.kept.pop(rid, None)
        return self.records.pop(rid, None)

    def add_others(self, other, letter):
        """Restrictions from another file hold here too. They are never saved here, and their ids show where they are from."""
        for r in other.records.values():
            if r["t"] in records.RESTRICTS and other.dismissed(r) is None:
                self.others[letter + r["id"][1:]] = dict(r, id=letter + r["id"][1:])

    def find(self, rid):
        return self.kept.get(rid) or self.records.get(rid) or self.others.get(rid)

    def dismissed(self, r):
        """A person's no to this record, if there is one that counts. A no to a restriction for all projects covers one for a single project."""
        for rid in dict.fromkeys((r["id"], records.everywhere(r))):
            no = self.records.get("D-" + rid[2:])
            if no and (not records.loosens(no) or records.mark(no) in self.accepted):
                return no
        return None

    def holds(self, r, now=None):
        """Does it count now? Not after it ended, not when it loosens something and nobody here said yes to
        that, and not when a person took it back. Between two people the later word counts."""
        if records.over(r, now or utcnow()) or records.loosens(r) and records.mark(r) not in self.accepted:
            return False
        no = None if r["t"] == "dismissed" else self.dismissed(r)
        return no is None or r["by"] != "auto" and r.get("at", "") > no.get("at", "") and not r["id"].startswith("F-")

    def active(self, kind, now=None):
        return [r for r in {**self.others, **self.records, **self.kept}.values() if r["t"] == kind and self.holds(r, now)]

    def waiting(self):
        """Records that loosen something and that nobody has accepted on this machine."""
        return [r for r in self.records.values() if records.loosens(r) and records.mark(r) not in self.accepted]
