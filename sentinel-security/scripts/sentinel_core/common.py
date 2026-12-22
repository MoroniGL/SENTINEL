"""Clock, sanitizing, hashing and small parsers shared by every module."""
from __future__ import annotations

import contextlib
import datetime as dt
import errno
import hashlib
import json
import os
import re
import stat
import unicodedata


class Pattern:
    """re.compile, done when it is first needed: every check is a program of its own, and needs few of the patterns."""
    __slots__ = ("pattern", "flags", "search", "match", "fullmatch", "finditer", "findall", "sub", "subn", "split")

    def __init__(self, pattern, flags=0):
        self.pattern, self.flags = pattern, flags

    def __getattr__(self, name):                  # only for what is not there yet
        if name not in self.__slots__:
            raise AttributeError(name)
        compiled = re.compile(self.pattern, self.flags)
        for n in self.__slots__[2:]:
            setattr(self, n, getattr(compiled, n))
        return getattr(self, name)


class SentinelError(Exception):
    """Something is wrong with the installation, a file or a command. The text is made for people."""


class Timeout(Exception):
    """Looking at one event took too long."""


def cause(exc):
    """What went wrong, in words that no outsider wrote: an error text may quote what was being read."""
    if isinstance(exc, (SentinelError, Timeout)):
        return clean(exc, 300)
    return type(exc).__name__ + (": " + exc.strerror if isinstance(exc, OSError) and exc.strerror else "")


# Controls, bidi marks, zero-width characters and the Unicode "tag" block, which
# can carry invisible text. None of them belongs in a log line or a prompt.
UNSAFE = Pattern("[\x00-\x1f\x7f-\x9f\u00ad\u061c\u115f\u1160\u180e\u200b-\u200f\u2028-\u202e"
                    "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\U000e0000-\U000e0fff]")


PINNED = None        # an ISO-8601 time that stands in for the clock; only tests set it


def utcnow():
    return parse_iso(PINNED) if PINNED else dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def parse_iso(text):
    d = dt.datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)


def iso(d):
    return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_days(text):
    """'30d' or '12h' as a timedelta."""
    m = re.fullmatch(r"\s*(\d{1,5})\s*([hd])\s*", str(text or ""))
    if not m or int(m.group(1)) == 0:
        raise SentinelError("durations look like 12h or 30d (got %r)" % (text,))
    n = int(m.group(1))
    return dt.timedelta(hours=n) if m.group(2) == "h" else dt.timedelta(days=n)


def clean(text, limit=200):
    """One safe line: no control, invisible or direction-changing characters, bounded."""
    s = UNSAFE.sub(" ", str(text if text is not None else ""))
    s = re.sub(r"\s+", " ", s).strip()
    return s[:limit] + ("…" if len(s) > limit else "")


def digest(value, size=16):
    """Short stable hash of bytes, of a string or of any JSON value."""
    if not isinstance(value, (str, bytes)):
        value = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    if isinstance(value, str):
        value = value.encode("utf-8", "surrogatepass")
    return hashlib.sha256(value).hexdigest()[:size]


def read_file(path, limit, follow=True):
    """The bytes of an ordinary file. OSError for everything else that a stranger's folder may hold
    under that name: a pipe that never ends, a device, a link to somewhere else, a file beyond the limit."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags if follow else flags | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not an ordinary file")
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise OSError(errno.EFBIG, "larger than %d kB" % (limit // 1000))
    return data


def fold(text):
    """Lowercase, without accents or look-alike forms, for comparing words."""
    s = unicodedata.normalize("NFKD", UNSAFE.sub("", text))
    return "".join(c for c in s if not unicodedata.combining(c)).lower()


def strings_in(value, limit=400_000):
    """Every string inside a JSON value, joined; bounded so huge outputs stay cheap. Names of fields
    count when they are more than a name, because whoever wrote the value may have put a text there."""
    out, size, stack = [], 0, [value]
    while stack and size < limit:
        v = stack.pop()
        if isinstance(v, str):
            out.append(v[:limit - size])
            size += len(out[-1]) + 1
        elif isinstance(v, dict):
            stack.extend(x for k, y in reversed(list(v.items())) for x in ((y,) if re.fullmatch(r"[\w-]{0,40}", str(k)) else (y, str(k))))
        elif isinstance(v, (list, tuple)):
            stack.extend(reversed(v))
    return "\n".join(out)


def leaves(value, name="", limit=2000, numbers=False):
    """(the name it is given under, the string) for every string inside a JSON value, and for every number when asked."""
    stack = [(name, value)]
    while stack and limit:
        name, v = stack.pop()
        if isinstance(v, str) or numbers and isinstance(v, (int, float)) and not isinstance(v, bool):
            limit -= 1
            yield name, str(v)
        elif isinstance(v, dict):
            stack.extend((str(k), x) for k, x in reversed(list(v.items())))
        elif isinstance(v, (list, tuple)):
            stack.extend((name, x) for x in reversed(v))


def read_bytes(path, limit):
    """The start of a file; None when it cannot be read. Only of a regular file: a pipe of that name would keep SENTINEL waiting."""
    with contextlib.suppress(OSError, ValueError):
        if os.path.isfile(path):
            with open(path, "rb") as fh:
                return fh.read(limit)
    return None


def read_text(path, limit=400_000):
    """The start of a file as text; "" when it cannot be read or is not text."""
    data = read_bytes(path, limit) or b""
    return "" if b"\0" in data[:2000] else data.decode("utf-8", "replace")


def is_within(path, root):
    """True when path is root or below it. Both must be absolute and normalized."""
    if not path or not root:
        return False
    root = root.rstrip("/") or "/"
    return path == root or path.startswith(root if root == "/" else root + "/")
