"""What a sed script does besides changing text: it can start programs, and read and write files."""
from __future__ import annotations

from .common import Pattern
from .lexer import HOLE, unescape

BETWEEN = Pattern(r"[\s;{}]*")
SECOND = Pattern(r"\s*,\s*")
OPENS = Pattern(r"[\s!]*")
LINES = Pattern(r"\d+(?:~\d+)?|\$|[+~]\d+")
FLAGS = Pattern(r"[gpiImM\d]*(e?)[gpiImM\d]*(?:w[ \t]*([^\n]*))?")
REST = Pattern(r"[ \t]*(?:\\\n)?([^\n]*)")                     # of the line
ADDED = Pattern(r"(?:[^\\\n]|\\[\s\S])*")                    # by a, i or c: a line that ends in a backslash goes on
LABEL = Pattern(r"[ \t]*[^\s;}]*")
NUMBER = Pattern(r"[ \t]*[\d.]*")                              # behind q, Q, l, L and v
CLASSES = Pattern(r"\[([:.=])[\s\S]{0,40}?\1\]")
SPECIAL = Pattern(r"&|\\(?:(\d)|[LUElu]|([^\n]))")           # in the new text of an `s`


def actions(script):
    """[(letter, text)]: `e` runs this command ("" stands for each line of the input), `w` writes this file and `r` reads it. `s` is an s///e:
    it runs its new text, with \u2026 for what only the input shows, and the rest of the line around it."""
    out, k = [], 0
    while k < len(script):
        k = address(script, BETWEEN.match(script, k).end())
        second = SECOND.match(script, k)
        k = OPENS.match(script, address(script, second.end()) if second else k).end()
        letter = script[k:k + 1]
        k += 1
        if letter in ("s", "y") and k < len(script):
            middle = closed(script, k + 1, script[k], letter == "s")
            end = closed(script, middle + 1, script[k])
            m = FLAGS.match(script, end + 1) if letter == "s" else None
            if m and m.group(1):
                out.append(("s", SPECIAL.sub(lambda x: HOLE if x.group(1) or x.group() == "&" else x.group(2) and unescape(x.group()) or "",
                                             script[middle + 1:end])))
            if m and m.group(2) is not None:
                out.append(("w", m.group(2)))
            k = m.end() if m else end + 1
        elif letter in ("e", "r", "R", "w", "W"):
            m = REST.match(script, k)
            out.append((letter.lower(), m.group(1)))
            k = m.end()
        elif letter in ("a", "i", "c"):
            k = ADDED.match(script, k).end()
        elif letter in ("b", "t", "T", ":"):
            k = LABEL.match(script, k).end()
        elif letter in ("q", "Q", "l", "L", "v"):
            k = NUMBER.match(script, k).end()
        elif letter == "#":
            k = REST.match(script, k).end()
    return out


def address(script, k):
    """Where the address that may begin here ends: 12, 0~2, $, +3, /x/I or \\,x,"""
    m = LINES.match(script, k)
    if m or script[k:k + 1] not in ("/", "\\"):
        return m.end() if m else k
    k += script[k] == "\\"
    k = closed(script, k + 1, script[k:k + 1], True) + 1
    while script[k:k + 1] in ("I", "M"):
        k += 1
    return k


def closed(script, k, mark, regex=False):
    """Where this part, which begins here, ends: at the next mark. In a regular expression one in [\u2026] does not count."""
    unclosed = 0
    while k < len(script) and script[k] != mark:
        if script[k] == "\\":
            k += 1
        elif regex and script[k] == "[" and k >= unclosed:
            end = k + 1 + script.startswith("^", k + 1)
            end += script.startswith("]", end)
            while end < min(len(script), k + 500) and script[end] not in "]\n":
                named = CLASSES.match(script, end)
                end = named.end() if named else end + 1
            k, unclosed = (end, 0) if script[end:end + 1] == "]" else (k, end)
        k += 1
    return k
