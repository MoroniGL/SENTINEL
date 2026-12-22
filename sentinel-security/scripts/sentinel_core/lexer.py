"""Splits the text of a shell command into operators and words: what a shell does before it runs anything."""
from __future__ import annotations

import contextlib
import re

from .common import Pattern
from .programs import watched

MAX_CHOICES = 32
KEYWORDS = {"if", "then", "elif", "else", "while", "until", "do", "!", "time", "{", "coproc"}
COMPARES = {"=", "==", "!=", "=~", "<", ">", "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef"}
OPENERS = {"{", "if", "while", "until", "for", "select"}
CLOSERS = {"fi", "done", "esac", "}"}
NAME = Pattern(r"[A-Za-z_][A-Za-z0-9_]*")
PARAMETER = Pattern(r"[1-9]\d*|[@*]")
HELD = Pattern(NAME.pattern + r"|\d+|[@*]")            # what may stand in ${…}: a variable, $0, $1 or all of $1, $2 …
SEQUENCE = Pattern(r"(-?\d{1,9}|[A-Za-z])\.\.(-?\d{1,9}|[A-Za-z])(?:\.\.-?\d+)?")
ASSIGN = Pattern(r"([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\+?=")
CASE = Pattern(r"case\s+(?:\"[^\"]*\"|\S+)\s+in\s")
OPERATORS = ("&>>", "<<<", "<<-", ";;&", "&&", "||", ";;", ";&", "|&", "&>", "<<", ">>", ">|", ">&", "<&", "<>", ";", "&", "|",
             "(", ")", "<", ">", "\n")
REDIRECTS = {"&>>", "&>", ">>", ">|", ">&", "<&", "<>", "<", ">", "3<"}
ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v",
           "\\": "\\", "'": "'", '"': '"', "?": "?"}
HOLE = "\u2026"               # stands for text that is only known when the command runs
PATHLIKE = Pattern(r"""(?<!\d)\.(?!\d)|~/|(?:^|[(;&|<>\s])["']?(?:/\w|\$\{?\w+\}?"?/[A-Za-z_~])""")       # in (( … )): this is no division


class Unreadable(Exception):
    """The command cannot be read with confidence."""


class Lexer:
    """Splits text into operators and words. A word is a list of parts: ("lit", text, quoted), ("var", name, None, quoted), ("item", …)
    likewise for ${name[0]}, ("edit", name, how, quoted) for ${name:-x} and the like, ("sub", script), ("from", script) for <(…),
    ("into", script) for >(…) or ("array", text). A fifth field of a "var" says that it stands at the edge of a list in braces, which
    may make its name longer."""

    def __init__(self, text):
        self.s, self.i, self.n = text, 0, len(text)
        self.spare = 200_000                 # characters that may be read twice, to see what (( and [[ begin

    def fail(self, why):
        raise Unreadable(why)

    def tokens(self):
        out, pending = [], []       # pending: heredocs whose body starts after this line
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t\r":
                self.i += 1
            elif c.isdigit() and re.compile(r"[1-9]\d*<(?![<&(>])").match(self.s, self.i):
                self.i = self.s.index("<", self.i) + 1             # 3< FILE: the program can read it, but not as its input
                out.append(("op", "3<"))
            elif self.s.startswith("\\\n", self.i):
                self.i += 2
            elif c == "#":
                end = self.s.find("\n", self.i)
                self.i = self.n if end < 0 else end
            elif c in "<>" and self.s.startswith("(", self.i + 1):
                out.append(("word", self.word()))
            elif c in "([" and self.whole(out):
                continue
            else:
                op = next((o for o in OPERATORS if self.s.startswith(o, self.i)), None)
                if op is None:
                    word = self.word()
                    if self.i < self.n and self.s[self.i] in "<>" and (literal(word) or "").isdigit():
                        continue             # a file descriptor number, as in 2>
                    if literal(word) in ("do", "{") and len(out) > 1 and out[-2][0] == "word" and literal(out[-2][1]) in ("for", "select") \
                            and begins_command(out[:-2]):
                        out.append(("op", ";"))             # for x do …, for (( … )) do …
                    out.append(("word", word))
                    continue
                self.i += len(op)
                if op in ("<<", "<<-"):
                    while self.i < self.n and self.s[self.i] in " \t":
                        self.i += 1
                    word = self.word()
                    slot = ["heredoc", ""]
                    out.append(slot)
                    pending.append((slot, "".join(p[1] for p in word if p[0] == "lit"), op == "<<-",
                                    any(p[0] == "lit" and p[2] for p in word)))
                    continue
                out.append(("op", op))
                if op == "\n" and pending:
                    for slot, mark, strip, quoted in pending:
                        slot[1] = (self.heredoc(mark, strip), quoted)
                    pending = []
        for slot, *_ in pending:
            slot[1] = ("", True)
        return out

    def whole(self, out):
        """Adds (( i < 10 )) or [[ a < b || c ]] as one token. False when it is to be read as commands: two subshells
        look like the first, and a shell that does not know [[ runs what comes after the || of the second."""
        start, tokens = self.i, None
        if self.spare < 0 or not (self.s.startswith("((", start) or re.match(r"\[\[\s", self.s[start:start + 3]) and begins_command(out)):
            return False
        with contextlib.suppress(Unreadable):
            tokens = self.arithmetic() if self.s[start] == "(" else self.test()
        self.spare -= self.i - start
        if tokens is None:
            self.i = start
        else:
            out.extend(tokens)
        return tokens is not None

    def arithmetic(self):
        """A (( … )); None when two subshells would run or write something in it."""
        text = self.balanced()
        lx = Lexer(text)
        lx.balanced()
        starts = any(watched(w) for w in re.findall(r"[\w./-]+", text)) or PATHLIKE.search(text)
        return [("sum", text)] if lx.i == lx.n and not starts else None

    def test(self):
        """A [[ … ]] and its words; None when something in it is no test, or could be a command after all."""
        self.i += 2
        words, writes, part, later = [], [], [], False
        while self.i < self.n:
            c, two = self.s[self.i], self.s[self.i:self.i + 2]
            if c in " \t\r" or two == "\\\n":
                self.i += len(two) if c == "\\" else 1
            elif len(part) == 2 and literal(part[1]) in COMPARES and two != "]]":
                part.append(self.operand())
                if literal(part[1]) == ">":            # a shell that does not know [[ writes to it
                    writes += [("op", ">"), ("word", part[2])]
            elif two in ("&&", "||", "]]") or c in "()|\n" or two == "! ":
                if part and not is_test(part, later):
                    return None
                words.extend(part)
                part, later = [], True
                self.i += 2 if two in ("&&", "||", "]]") else 1
                if two == "]]":
                    return [("test", words)] + writes
            elif c in "<>" and two not in ("<(", ">("):
                part.append([("lit", c, False)])
                self.i += 1
            else:
                part.append(self.word())
                if not part[-1]:
                    return None
        return None

    def operand(self):
        """The right side of a comparison, up to white space. In a pattern ( | ) are text."""
        parts, depth = [], 0
        while self.i < self.n:
            c = self.s[self.i]
            special = c in "()|&;<> \t\r\n" and not self.s.startswith(("<(", ">("), self.i)
            if special and not depth and c != "(":
                break
            if special:
                depth += {"(": 1, ")": -1}.get(c, 0)
                parts.append(("lit", c, False))
                self.i += 1
            else:
                parts += self.word()
        return parts

    def heredoc(self, mark, strip):
        lines = []
        while self.i < self.n:
            end = self.s.find("\n", self.i)
            end = self.n if end < 0 else end
            line = self.s[self.i:end]
            self.i = min(self.n, end + 1)
            if (line.lstrip("\t") if strip else line) == mark:
                break
            lines.append(line.lstrip("\t") if strip else line)
        return "\n".join(lines)

    def word(self):
        parts, buf = [], []

        def flush():
            if buf:
                parts.append(("lit", "".join(buf), False))
                buf.clear()
        while self.i < self.n:
            c = self.s[self.i]
            if c == "(" and not parts and ASSIGN.fullmatch("".join(buf)):
                flush()                      # files=(a b c)
                parts.append(("array", self.balanced()))
                continue
            if c in " \t\r\n;&|()":
                break
            if c in "<>":
                if self.s.startswith("(", self.i + 1) and not buf and not parts:
                    self.i += 1
                    parts.append(("from" if c == "<" else "into", self.balanced()))
                    continue
                break
            if c == "\\":
                if self.i + 1 < self.n and self.s[self.i + 1] != "\n":
                    flush()
                    parts.append(("lit", self.s[self.i + 1], True))
                self.i += 2
            elif c == "'":
                end = self.s.find("'", self.i + 1)
                if end < 0:
                    self.fail("a quote is never closed")
                flush()
                parts.append(("lit", self.s[self.i + 1:end], True))
                self.i = end + 1
            elif c == '"':
                flush()
                self.i += 1
                parts.extend(self.double())
            elif c == "`":
                flush()
                parts.append(("sub", self.backtick()))
            elif c == "$":
                part = self.dollar(False)
                if part is None:
                    buf.append("$")
                else:
                    flush()
                    parts.extend(part)
            else:
                buf.append(c)
                self.i += 1
        flush()
        return parts

    def double(self):
        """Inside double quotes, up to the closing one."""
        parts, buf = [("lit", "", True)], []
        while self.i < self.n:
            c = self.s[self.i]
            if c == '"':
                self.i += 1
                if buf:
                    parts.append(("lit", "".join(buf), True))
                return parts
            if c == "\\" and self.i + 1 < self.n:
                nxt = self.s[self.i + 1]
                if nxt in '$`"\\':
                    buf.append(nxt)
                elif nxt != "\n":
                    buf.append("\\" + nxt)
                self.i += 2
            elif c in "$`":
                part = [("sub", self.backtick())] if c == "`" else self.dollar(True)
                if part is None:
                    buf.append("$")
                    continue
                if buf:
                    parts.append(("lit", "".join(buf), True))
                    buf = []
                parts.extend(part)
            else:
                buf.append(c)
                self.i += 1
        self.fail("a quote is never closed")

    def backtick(self):
        self.i += 1
        buf = []
        while self.i < self.n:
            c = self.s[self.i]
            if c == "`":
                self.i += 1
                return "".join(buf)
            if c == "\\" and self.i + 1 < self.n and self.s[self.i + 1] in "`\\$":
                buf.append(self.s[self.i + 1])
                self.i += 2
            else:
                buf.append(c)
                self.i += 1
        self.fail("a backtick is never closed")

    def balanced(self):
        """The text inside ( … ), aware of quotes and nesting. Starts on the '('."""
        start, depth, cases = self.i + 1, 0, []
        while self.i < self.n:
            c = self.s[self.i]
            if c == "\\":
                self.i += 2
                continue
            if c == "'":
                end = self.s.find("'", self.i + 1)
                if end < 0:
                    self.fail("a quote is never closed")
                self.i = end + 1
                continue
            if c == '"':
                self.i += 1
                self.double()
                continue
            if c == "`":
                self.backtick()
                continue
            if c == "#" and self.s[self.i - 1] in " \t\n;(":
                end = self.s.find("\n", self.i)
                self.i = self.n if end < 0 else end
                continue
            if self.s.startswith("<<", self.i) and not self.s.startswith("<<<", self.i):
                m = re.compile(r"<<-?[ \t]*(['\"]?)([\w.-]+)\1").match(self.s, self.i)
                if m:                       # a heredoc inside $( … ): its body is not syntax
                    line = self.s.find("\n", m.end())
                    close = re.compile(r"^\t*%s$" % re.escape(m.group(2)), re.M).search(self.s, line + 1) \
                        if line >= 0 else None
                    if close:
                        self.i = close.end()
                        continue
            if c in "ce" and self.s[self.i - 1] in " \t\n;&|({":        # the ) of a case label closes nothing
                if CASE.match(self.s, self.i):
                    cases.append(depth)
                elif cases and re.compile(r"esac\b").match(self.s, self.i):
                    cases.pop()
            if c == "(":
                depth += 1
            elif c == ")" and not (cases and cases[-1] == depth):
                depth -= 1
                if depth == 0:
                    self.i += 1
                    return self.s[start:self.i - 1]
            self.i += 1
        self.fail("a parenthesis is never closed")

    def dollar(self, quoted):
        """What follows a $. None when it is just a dollar sign."""
        s, i = self.s, self.i
        nxt = s[i + 1] if i + 1 < self.n else ""
        if nxt == "(":
            self.i += 1
            inner = self.balanced()
            if inner.startswith("(") and inner.endswith(")"):      # $(( arithmetic )) is a number, like $#
                return [("var", "#", None, quoted)] + [("sub", x) for x in nested(inner[1:-1])]
            return [("sub", inner)]
        if nxt == "{":
            depth, j = 0, i + 1
            while j < self.n:
                if s[j] == "\\":
                    j += 1
                elif s[j] == "{":
                    depth += 1
                elif s[j] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            else:
                self.fail("a brace is never closed")
            body = s[i + 2:j]
            self.i = j + 1
            m = HELD.match(body, len(body) > 1 and body[0] == "!")
            at = re.compile(r"\[[^\]$`]*\]|").match(body, m.end()) if m else None
            if m and m.start() == 0 and at.end() == len(body):
                return [("item" if at.group(0) not in ("", "[@]", "[*]") else "var", m.group(0), None, quoted)]
            how = body[at.end():] if m else ""
            edit = [("edit", m.group(0), "!" * m.start() + how, quoted)] if m else [("var", "", None, quoted)]
            return edit + [("sub", x) for x in nested(body) if not re.match(r":?[-=+?]", how)]           # those are read with the word
        if nxt == "'" and not quoted:
            return [("lit", self.ansi_c(), True)]
        if nxt == '"' and not quoted:
            self.i += 2
            return self.double()
        m = NAME.match(s, i + 1)
        if m:
            self.i = m.end()
            return [("var", m.group(0), None, quoted) + (True,) * (not quoted and s[self.i:self.i + 1] in ("{", ",", "}"))]
        if nxt and nxt in "0123456789@*#?$!-":
            self.i += 2
            return [("var", nxt, None, quoted)]
        self.i += 1
        return None

    def ansi_c(self):
        """$'…' with its escapes decoded, so \\x72\\x6d reads as rm."""
        m = re.compile(r"((?:[^'\\]|\\.)*)'", re.S).match(self.s, self.i + 2)
        if m is None:
            self.fail("a quote is never closed")
        self.i = m.end()
        return unescape(m.group(1))


def unescape(text, zero=False):
    """Characters written as \\x72, \\162 or \\n, the way $'…' and printf read them. `zero`: \\0162 is an r, as in a %b."""
    def character(m):
        code = m.group(1) or m.group(2)
        if code or m.group(3):
            value = int(code, 16) if code else int(m.group(3), 8) & 0xFF
            return chr(value) if value < 0x110000 else "\ufffd"
        return chr(ord(m.group(4)) & 0x1F) if m.group(4) else ESCAPES.get(m.group(5), "\\" + m.group(5))
    return re.sub(r"\\(?:x([0-9a-fA-F]{1,2})|[uU]([0-9a-fA-F]{1,8})|%s([0-7]{1,3})|c(.)|(.))" % ("0?" * zero), character, text, flags=re.S)


def nested(text):
    """The commands inside an expansion this reader does not evaluate."""
    return without_commands(text)[0]


def without_commands(text):
    """The commands in $( … ) and ` … `, and the text with … in their place."""
    out, rest, lx = [], [], Lexer(text)
    while lx.i < lx.n:
        start, c = lx.i, lx.s[lx.i]
        if c == "`":
            out.append(lx.backtick())
        elif lx.s.startswith("$(", start):
            lx.i += 1
            out.append(lx.balanced())
        else:
            lx.i += 1 + (c == "\\")
            rest.append(text[start:lx.i])
            continue
        rest.append(HOLE)
    return out, "".join(rest)


def whole_word(text, quoted):
    """The parts of a text that stands for one word, as after the :- in ${NAME:-…}."""
    if quoted:
        return Lexer(re.sub(r'(?<!\\)"', "", text) + '"').double()
    lexer, parts = Lexer(text), []
    while lexer.i < lexer.n:
        parts += lexer.word()
        if lexer.i < lexer.n:                     # a space or a bracket is text here
            parts.append(("lit", lexer.s[lexer.i], True))
            lexer.i += 1
    return parts


def unquoted(part):
    """Is this part of a word text without quotes?"""
    return part[0] == "lit" and not part[2]


def literal(word):
    """The text of a word written plainly, without quotes or expansions; else None."""
    return word[0][1] if len(word) == 1 and unquoted(word[0]) else None


def expand_braces(parts):
    """a{b,c}d becomes two words, as in the shell: {cat,.env} runs cat on .env. So does a{1..2}d."""
    if not any(unquoted(p) and "{" in p[1] for p in parts):
        return [parts]
    spare = 200_000

    def step(marks):
        nonlocal spare
        spare -= marks
        if spare < 0:
            raise Unreadable("a brace list is too long")

    def words(marks, depth=0):
        """Every word that these marks become, from the first list on."""
        k = 0
        while k < len(marks):
            begins = marks[k] == ("lit", "{", False) and (k or marks[1:2] != [("lit", "}", False)])         # {},} is only text
            end = list_end(marks, k) if begins else k
            step((end or len(marks)) - k)
            these = items(marks[k + 1:end], depth + 1) if end and end > k else []
            if these:
                rest = words(marks[end + 1:], depth + 1)
                step(len(these) * len(rest) * len(marks))
                return [marks[:k] + this + others for this in these for others in rest]
            k = (end or k) + 1
        return [marks]

    def items(marks, depth):
        """What a list stands for. Nothing when it is only text."""
        if depth > 99:
            raise Unreadable("lists in braces are nested too deeply")
        if not any("," in mark[1] for mark in marks):
            return sequence("".join(mark[1] if unquoted(mark) else " " for mark in marks))
        out, level = [[]], 0
        for mark in marks:
            sign = mark[1] if unquoted(mark) else ""
            level = max(0, level + {"{": 1, "}": -1}.get(sign, 0))
            if sign == "," and not level:
                out.append([])
            else:
                out[-1].append(mark)
        return [word for item in out for word in words(item, depth)]

    marks = [m for p in parts for m in ([("lit", t, False) for t in re.split(r"([{},]|\.\.)", p[1]) if t] if unquoted(p) else [p])]
    return [longer_names(word) for word in words(marks) if word]          # an empty one disappears


def longer_names(word):
    """Braces come before variables: $x{a,b} is $xa $xb. Nobody knows what is in a variable whose name grew like that."""
    return [("var", "", None, False) if p[4:] and unquoted(after) and re.match(r"\w", after[1]) else p
            for p, after in zip(word, word[1:] + [("lit", "", False)])]


def list_end(marks, k):
    """Where the list in braces that begins at k ends; None when it is just a brace. Without a comma or .. it goes on after its first }."""
    level, several = 0, False
    for n in range(k + 1, len(marks)):
        sign = marks[n][1] if unquoted(marks[n]) else ""
        if sign == "{":
            level += 1
        elif sign == "}" and level:
            level -= 1
        elif sign == "}" and several:
            return n
        elif not level and (sign == "," or sign == ".." and marks[n + 1:n + 2] != [("lit", "}", False)]):
            several = True
    return None


def sequence(text):
    """The words of {1..3} or {a..c}. Nothing when it is no such list, or a long one: there a number more or less makes no difference."""
    m = SEQUENCE.fullmatch(text)
    if not m or m.group(1).isalpha() != m.group(2).isalpha():
        return []
    letters, width = m.group(1).isalpha(), max(map(len, m.groups())) if re.search(r"(?<!\d)0\d", text) else 0       # {01..10}
    first, last = (ord(x) if letters else int(x) for x in m.groups())
    if abs(first - last) >= MAX_CHOICES and not letters:
        return []
    values = range(first, last + 1) if first <= last else range(first, last - 1, -1)
    return [[("lit", chr(v) if letters else str(v).zfill(width), False)] for v in values]


def assignment(word):
    """What matched NAME=, NAME+= or NAME[key]= at the front of a word, and the parts of the value; else None."""
    text = ""
    for k, p in enumerate(word):
        if p[0] != "lit" or (k == 0 and p[2]):
            return None
        m = ASSIGN.match(text + p[1])
        if m and not p[2]:
            return m, [("lit", (text + p[1])[m.end():], False)] + list(word[k + 1:])
        text += p[1]
        if not re.match(r"[A-Za-z_][A-Za-z0-9_]*(?:\[|$)", text):
            return None
    return None


def begins_command(out):
    """After these tokens, would the next word be the name of a program?"""
    k = len(out)
    while k and out[k - 1][0] == "word" and literal(out[k - 1][1]) in KEYWORDS:
        k -= 1
    return not k or out[k - 1][0] == "op" and out[k - 1][1] not in REDIRECTS | {"<<<"}


def group_end(tokens, k):
    """Where the script goes on after the { … }, ( … ), if … fi and so on that begins at token k; k itself when none does."""
    opened, begins, label, name = [], True, False, False       # begins: a word here is a keyword or a program; label: it is a pattern of a case
    for n in range(k, len(tokens)):
        kind, value = tokens[n]
        word = value if kind == "op" else literal(value) if kind == "word" and (begins or label) else None
        if label and word not in (")", "esac"):
            continue
        if not label and (word in OPENERS or word in ("(", "case")):
            opened.append(word)
        elif not opened:
            return k
        elif word in CLOSERS or word == ")" and not label:
            opened.pop()
            if not opened:
                return n + 1
        label = word == "case" or word in (";;", ";&", ";;&") and opened[-1:] == ["case"]
        begins = kind == "op" and value not in REDIRECTS | {"<<<"} or word in KEYWORDS or word in CLOSERS or name       # function NAME {
        name = word == "function"
    return len(tokens)


def is_test(part, later):
    """x, -f x or x = y. After a || it must not begin with a program: a shell that does not know [[ would start it."""
    head = "".join(p[1] for p in part[0] if p[0] == "lit")
    if len(part) > 3 or later and (watched(head) or "/" in head):
        return False
    return len(part) == 1 or (re.fullmatch(r"-\w", head) is not None if len(part) == 2 else literal(part[1]) in COMPARES)
