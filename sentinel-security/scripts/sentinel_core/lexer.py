"""Splits the text of a shell command into operators and words: what a shell does before it runs anything.

bash, zsh, dash and ksh do not read every text alike. Where one of them would run what another takes for text, this raises Unreadable, so
that a person is asked."""
from __future__ import annotations

import contextlib
import re
import sys

from .common import Pattern
from .programs import watched

MAX_CHOICES = 32
DEEPEST = 40                # ( … ), ${ … } and $(( … )) in one another
MOST = 3_000_000            # characters that one command makes this read, over and over where they are nested
KEYWORDS = {"if", "then", "elif", "else", "while", "until", "do", "!", "time", "{", "coproc"}
COMPARES = {"=", "==", "!=", "=~", "<", ">", "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef"}
OPENERS = {"{", "if", "while", "until", "for", "select"}
CLOSERS = {"fi", "done", "esac", "}"}
RESERVED = KEYWORDS | CLOSERS           # behind these, a command may begin without a sign between
COMPOUND = OPENERS | {"case", "[["}
NAME = Pattern(r"[A-Za-z_][A-Za-z0-9_]*")
PARAMETER = Pattern(r"[1-9]\d*|[@*]")
HELD = Pattern(NAME.pattern + r"|\d+|[@*]")            # what may stand in ${…}: a variable, $0, $1 or all of $1, $2 …
SEQUENCE = Pattern(r"(-?\d{1,9}|[A-Za-z])\.\.(-?\d{1,9}|[A-Za-z])(?:\.\.-?\d+)?")
ASSIGN = Pattern(r"([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\+?=")
SIMPLE = Pattern(r"\$\{[!#]?(?:\w+|[@*?$!#-])(?:\[[\w@*]*\])?\}")                       # ${NAME}, ${#NAME}, ${NAME[0]}
MODIFIED = Pattern(r"(?::(?:[aAcehlpPqQrtux&](?![\w-])|g?s(\W)(?:(?!\1)[^\s;&|])*\1(?:(?!\1)[^\s;&|])*\1?))+")          # in zsh, $x:h is the folder of $x
FLAGGED = Pattern(r"(?:[=~^]{1,2}|\+)([A-Za-z_]\w*)")                                # and $=x is $x, cut into words
QUALIFIER = Pattern(r"(?<=[\w*?\]}'\"./-])\([^()\s'\"]*(?:e([^\w\s|)])[^\n]*\1|e[\[{<]|(?<![\w)])\+[A-Za-z_])")          # and *(e:…:) runs something for each file
ENDED = Pattern(r"(?:\\\n)*(?:[ \t\n;&|)]|[<>](?!\()|\Z)")                                   # what follows no longer belongs to the word
BODY = Pattern(r"\(\)\s*(?:[({]|\[\[|(?:if|for|while|until|case|select)\b)")                # what follows the name of a function
OLD_SUM = Pattern(r"\$\[[\w\s+*%$!=?:,.()-]*\]")                                       # $[ … ], as $(( … )) was written once
NEXT = (";;", ";&", ";;&", ";|")            # what ends one of the parts of a case
SOME_KNOW = {"coproc", "function", "repeat", "select", "time"}
OPERATORS = ("&>>", "<<<", "<<-", ";;&", "&&", "||", ";;", ";&", ";|", "|&", "&>", "&!", "&|", "<<", ">>", ">|", ">&", "<&", "<>", ";", "&", "|",
             "(", ")", "<", ">", "\n")
REDIRECTS = {"&>>", "&>", ">>", ">|", ">&", "<&", "<>", "<", ">", "3<"}
TAKES_WORD = REDIRECTS | {"<<<", "3<<<"}
FURTHER = Pattern(r"(?:[1-9]\d*|\{[A-Za-z_]\w*\})(?=<(?![&(>]))|\{[A-Za-z_]\w*\}(?=[<>](?!\())")          # 3< or {fd}>: which input or output
ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v",
           "\\": "\\", "'": "'", '"': '"', "?": "?"}
HOLE = "\u2026"               # stands for text that is only known when the command runs
AS_ON_MACOS = sys.platform == "darwin"          # is the bash here the one from 2007?
VARIABLE = Pattern(r"\$\{[+#!]?(\w+)(?:\[[\w@*]*\])?(?:(?:%%?|##?)[\w.*?-]*)?\}|\$\+?(\w+)(?:\[[\w@*]*\])?")
ELEMENT = Pattern(r"\[-?\d{1,4}(?:,-?\d{1,4})?\]")
STARTED = Pattern(r"(?:^|[;&|(])\s*\$\{?\w+\}?\s+(?:[A-Za-z~/$.]|-[A-Za-z])")               # nor is $x -rf y
PLAIN = Pattern(r"\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})")
PATHLIKE = Pattern(r"""(?<!\d)\.(?!\d)|~/|(?:^|[(;&|<>\s])["']?(?:/\w|\$\{?\w+\}?"?/[A-Za-z_~])""")       # in (( … )): this is no division


class Unreadable(Exception):
    """The command cannot be read with confidence."""


class Cut(str):
    """The text of a $( … ) as bash 3 cuts it out. It may end inside a case; then that shell runs the lines before it."""


class Open:
    """The ( and case that are open where the lexer is. They tell the ) that ends a subshell from the one after a pattern of a case."""

    def __init__(self, inside, plain):
        self.inside, self.plain = inside, plain           # is it in a ( … )? In a list of words, where `case` is one of them?
        self.open, self.braces = [], 0                     # braces: how many { … } are open
        self.coming, self.sure = 0, True                   # the words that a `case WORD in` still needs; does every shell see a case there?
        self.doubt = False                                 # does only some shell see that a command begins after the last words?
        self.pattern = None                                # in a pattern: how many ( in it are open
        self.first = self.round = False                    # is nothing of it read yet? Did it begin with a ( of its own?
        self.begin = 0                                     # the first token after the last operator

    def word(self, word, out):
        """This word as a token. The `in` of a case becomes an operator, so that every reader of the tokens sees the same cases."""
        text, first, self.first = literal(word), self.first, False
        if self.plain:
            pass
        elif self.coming:
            self.coming -= 1
            if not self.coming and text != "in" and self.sure:
                raise Unreadable("a case has no in")
            if not self.coming and text == "in" and self.sure is not False:
                if self.sure is None:
                    raise Unreadable("not every shell sees a case in it")
                self.open.append("case")
                self.pattern, self.first, self.round = 0, True, False
                return "op", "in"
        elif self.pattern is not None:
            if text == "esac":
                if not first or self.round:
                    raise Unreadable("not every shell sees where a case in it ends")
                self.open.pop()
                self.pattern = None
        elif text == "esac" and self.open[-1:] == ["case"] and begins_command(out):
            self.open.pop()
        elif text == "case":
            begins, doubt = begins_command(out), self.doubt or any(literal(w) in SOME_KNOW for kind, w in out[self.begin:self.begin + 99] if kind == "word")
            self.coming, self.sure = 2, True if begins and not doubt else None if begins or self.inside else False
        elif text in ("{", "}") and begins_command(out):
            self.braces += 1 if text == "{" else -1
        return "word", word

    def sign(self, op):
        """Is this the ) that closes what the lexer is in?"""
        self.coming, self.doubt = self.coming if op == "\n" else 0, False
        if self.pattern is not None:
            if op == "(":
                self.pattern += 1
            elif op == ")":
                self.pattern = self.pattern - 1 if self.pattern else None
            elif op not in ("|", "\n", "<", ">"):
                raise Unreadable("a pattern of a case has a sign in it that does not belong there")
            self.first = self.first and op == "\n"
        elif op == "(":
            self.open.append("(")
        elif op == ")" and self.open[-1:] == ["("]:
            self.open.pop()
        elif op == ")" and self.inside:
            if self.open:
                raise Unreadable("a parenthesis is closed inside a case")
            return True
        elif op in NEXT and self.open[-1:] == ["case"]:
            self.pattern, self.first, self.round = 0, True, False
        return False


class Lexer:
    """Splits text into operators and words. A word is a list of parts: ("lit", text, quoted), ("var", name, index, quoted) with the index
    None or "[@]" or "[*]", ("item", …) likewise for ${name[0]} and ("bare", …) for $name[0], ("edit", name, how, quoted, index) for ${name:-x}
    and the like, ("sub", script), ("from", script) for <(…), ("into", script) for >(…), ("array", text) or ("pattern", text). A fifth field of
    a "var" says that it stands at the edge of a list in braces, which may make its name longer. `old`: as bash 3 reads it, which knows no case, heredoc or # after a sign inside $( … )."""

    def __init__(self, text, old=False, within=None):
        """`within`: the lexer of the text that this one is a part of."""
        self.s, self.i, self.n, self.old = text, 0, len(text), old
        self.level, self.work = (within.level, within.work) if within else (0, [0])
        self.spare = 200_000                 # characters that may be read twice, to see what (( and [[ begin
        self.known = {}                      # what the $ at some place begins, for those that are looked at again
        self.mixed = False                   # is this a text in which not every shell takes the \\ of a \\" in ` … ` away?
        self.lines = [], 0                   # the tokens, and how many of them there are up to the last end of a line that is not inside a ( … )
        self.unclosed = False                # did the text end inside a ( … ) or a case?

    def fail(self, why):
        raise Unreadable(why)

    def tokens(self, inside=False, plain=False):
        """The operators and words. `inside`: up to the ) that closes what the lexer is in. `plain`: of a list, in which `case` is only a word."""
        out, pending, state, further = [], [], Open(inside, plain), ""         # pending: heredocs whose body starts after this line
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t":
                self.i += 1
            elif (c.isdigit() or c == "{") and not further and FURTHER.match(self.s, self.i):
                self.i = FURTHER.match(self.s, self.i).end()       # 3< FILE: the program can read it, but not as its input
                further = "3" * (self.s[self.i] == "<" and not self.s.startswith(("<&", "<>"), self.i))
            elif self.s.startswith("\\\n", self.i):
                self.i += 2
            elif c == "#":
                end = self.s.find("\n", self.i)
                self.i = self.n if end < 0 else end
            elif c in "([" and not plain and state.pattern is None and self.whole(out):
                continue
            else:
                op = None if c in "<>" and self.s.startswith("(", self.i + 1) else next((o for o in OPERATORS if self.s.startswith(o, self.i)), None)
                if op in ("&!", "&|"):                             # zsh: and forget it
                    op, self.i = "&", self.i + 1
                if op is None:
                    self.command_word(out, state)
                    continue
                self.i += len(op)
                if op in (">", ">>", "&>", "&>>", ">&") and self.s.startswith("!", self.i):
                    self.fail("only some shells know what >! means")
                if re.compile(r"\\\n[<>&|;(]").match(self.s, self.i) and op not in ("(", ")", "\n"):
                    self.fail("an operator goes on in the next line")
                if op == "(" and state.first:                      # it may stand before a pattern
                    state.first, state.round = False, True
                    continue
                if op == "(" and QUALIFIER.match(self.s, self.i - 1):
                    self.fail("zsh runs what stands in the parentheses of a pattern")
                if state.sign(op):
                    if pending:
                        self.fail("a heredoc has no text in the parentheses that it is in")
                    return out
                if op in ("<<", "<<-"):
                    out.append(["further" if further else "heredoc", ""])
                    pending.append((out[-1], *self.mark(), op == "<<-"))
                    further = ""
                    continue
                if op == "\n" and state.coming == 1 and state.sure is None:
                    self.fail("not every shell sees a case in it")
                if op != "\n" or state.coming != 1 or not state.sure:              # case WORD may stand on a line of its own
                    out.append(("op", further + op))
                    state.begin, further = len(out), ""
                if op == "\n":
                    for slot, mark, quoted, strip in pending:
                        slot[1] = (self.heredoc(mark, quoted, strip, inside), quoted)
                    pending = []
                    self.lines = (out, len(out)) if not (inside or state.open) else self.lines
                elif self.old and not (inside or state.open) and op in (")", *NEXT):
                    self.fail("a sign does not belong there")
        if inside:
            self.fail("a parenthesis is never closed")
        self.unclosed = bool(state.open or state.coming or state.pattern is not None)
        for slot, *_ in pending:
            slot[1] = ("", True)
        return out

    def command_word(self, out, state):
        """The next word, and the signs that a shell sees between it and the last one, or in it."""
        if self.s.startswith("{" * 9, self.i):
            self.fail("a row of braces is too long")
        start, dash = self.i, bool(out) and out[-1] in (("op", "<&"), ("op", ">&")) and self.s.startswith("-", self.i)
        word = [("lit", "-", False)] if dash else self.word(not (state.plain or begins_command(out)))
        self.i += dash                                   # what comes after <&- is a word of its own
        if self.i < self.n and self.s[self.i] in "<>" and (literal(word) or "").isdigit():
            return                                       # a file descriptor number, as in 2>
        if state.plain or state.coming or state.pattern is not None:
            out.append(state.word(word, out))
            return
        text, second = literal(word), literal(out[-2][1]) if len(out) > 1 and out[-2][0] == "word" else None
        if second in ("for", "select", "repeat") and (text in ("do", "{") or second == "repeat") and begins_command(out[:-2]):
            out.append(("op", ";"))                      # for x do …, for (( … )) do …, and zsh's repeat 3 …
            state.begin, state.doubt = len(out), second == "repeat"
        if text == "always" and out[-1:] == [("word", [("lit", "}", False)])]:
            out.append(("op", ";"))                      # zsh: { … } always { … }
            state.begin = len(out)
            return
        begins = begins_command(out)
        if text == "{" and not begins and first_word(out, state.begin) == "function" or text in COMPOUND and second == "coproc" and begins_command(out[:-2]):
            out.append(("op", ";"))                      # zsh: function NAME NAME { … }; and bash: coproc NAME { … }
            state.begin, state.doubt, begins = len(out), True, True
        if begins and self.s.startswith("}", start) and text != "}":
            self.fail("something follows a } without a blank")
        marks = marks_of(word) if begins and text != "{" and self.s.startswith("{", start) else []
        if marks and list_end(marks, 0) is None:         # {echo a}: only zsh sees a group in it
            self.i, word, state.doubt = start + 1, [("lit", "{", False)], True
        if state.braces > 0 and text == "}" and not begins:
            out.append(("op", ";"))                      # and there { echo a } is a whole group
            state.begin = len(out)
        ends = state.braces > 0 and text != "}" and word and unquoted(word[-1]) and word[-1][1].endswith("}")
        if ends and sum({"{": 1, "}": -1}.get(m[1], 0) for m in marks_of(word) if unquoted(m)) < 0:
            out += [state.word(word[:-1] + [("lit", word[-1][1][:-1], False)] * (len(word[-1][1]) > 1), out), ("op", ";")]
            state.begin = len(out)
            word = [("lit", "}", False)]                 # and in { echo a} as well
        out.append(state.word(word, out))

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
        text = self.sum()
        plain = VARIABLE.sub(lambda m: "$" + (m.group(1) or m.group(2)), text or "")         # ${node%%.*} and $+commands[node] are no programs
        starts = text is None or any(watched(w) for w in re.findall(r"[\w./-]+", re.sub(r"\$\w+", " ", plain))) or PATHLIKE.search(plain) or STARTED.search(plain)
        return None if starts else [("sum", text)]

    def sum(self):
        """The text inside (( … )), where # begins no comment and << no heredoc. None when its first ( is closed too early: then both open
        a subshell. Starts on the first."""
        start, depth, sums, odd = self.i, 0, True, False
        while self.i < self.n:
            c = self.s[self.i]
            if c == '"':
                self.i += 1
                self.double()
            elif c == "`":
                self.backtick(True)
            elif c == "$":
                self.dollar(True)
            elif c == "'":
                end = self.s.find("'", self.i + 1) + 1 or self.fail("a quote is never closed")
                odd = odd or re.search(r"[()]", self.s[self.i:end]) is not None
                self.i = end
            else:
                depth += {"(": 1, ")": -1}.get(c, 0)
                self.i += 1 + (c == "\\")
                if not depth:
                    if sums and odd:
                        self.fail("a parenthesis in quotes, in a sum")
                    return self.s[start + 2:self.i - 2] if sums else None
                if c == ")" and depth == 1 and not self.s.startswith(")", self.i):
                    sums = False
        self.fail("a parenthesis is never closed")

    def test(self):
        """A [[ … ]] and its words; None when something in it is no test, or could be a command after all."""
        self.i += 2
        words, writes, part, later = [], [], [], False
        while self.i < self.n:
            c, two = self.s[self.i], self.s[self.i:self.i + 2]
            if c in " \t" or two == "\\\n":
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
            special = c in "()|&;<> \t\n" and not self.s.startswith(("<(", ">("), self.i)
            if special and not depth and c != "(":
                break
            if special:
                depth += {"(": 1, ")": -1}.get(c, 0)
                parts.append(("lit", c, False))
                self.i += 1
            else:
                parts += self.word()
        return parts

    def mark(self):
        """The word after a <<, which nothing is put into: <<$x ends at a line $x. And whether some of it is quoted."""
        while self.s.startswith((" ", "\t"), self.i):
            self.i += 1
        start = self.i
        word = self.word()
        raw = self.s[start:self.i]
        if all(p[0] == "lit" for p in word) and not re.search(r"\$['\"]", raw):
            mark, quoted = "".join(p[1] for p in word), any(p[2] for p in word)
        else:
            mark, quoted = raw, False
        if "\n" in mark or self.s.startswith("(", self.i) or mark == raw != "" and re.search(r"[$`]", raw) and re.search(r"['\"\\]", raw):
            self.fail("not every shell sees where a heredoc in it ends")
        return mark, quoted

    def heredoc(self, mark, quoted, strip, inside):
        """The text up to the line `mark`. A \\ at the end of a line joins it to the next one, unless the mark is quoted. In a ( … ) the ) may
        stand on the last line."""
        lines, held = [], ""
        while self.i < self.n:
            end = self.s.find("\n", self.i)
            end = self.n if end < 0 else end
            line = self.s[self.i:end]
            line = line.lstrip("\t") if strip and not held else line
            after = line[len(mark):] if inside and not held and line.startswith(mark) else ""
            if ")" in after:
                if not re.match(r"[ \t]*\)", after):
                    self.fail("not every shell sees where a heredoc in it ends")
                self.i = end - len(after)
                break
            self.i = min(self.n, end + 1)
            if not quoted and re.search(r"(?<!\\)(?:\\\\)*\\$", line) and end < self.n:
                held += line[:-1]
                continue
            if held + line == mark:
                if held:
                    self.fail("not every shell sees where a heredoc in it ends")
                break
            lines.append(held + line)
            held = ""
        return "\n".join(lines + [held] * bool(held))

    def word(self, patterns=False):
        """The parts of a word. `patterns`: may a ( in it belong to a pattern, as in !(a|b)? Where a command begins it does not."""
        parts, buf = [], []

        def flush():
            nonlocal buf
            if buf:
                parts.append(("lit", "".join(buf), False))
                buf = []
        while self.i < self.n:
            c = self.s[self.i]
            if c == "(" and not parts and ASSIGN.fullmatch("".join(buf)):
                flush()                      # files=(a b c)
                parts.append(("array", self.array()))
                if not ENDED.match(self.s, self.i):
                    self.fail("not every shell sees where a word with a list in it ends")          # x=()echo rm: bash runs rm, zsh echo
                break
            if c == "(" and buf == ["="] and not parts:                               # zsh: diff =(a) =(b), files with what these print
                buf = []
                parts.append(("from", self.script()))
                continue
            if c == "(" and (buf or parts) and (patterns or not BODY.match(self.s, self.i)) and (
                    patterns and not self.s.startswith("()", self.i) or (buf[-1] in "!@+?*" and buf != ["!"] if buf else parts[-1][0] == "pattern")):
                if QUALIFIER.match(self.s, self.i):
                    self.fail("zsh runs what stands in the parentheses of a pattern")
                buf = buf[:-1] if buf and buf[-1] in "!@+?*" else buf               # !(a|b): the walker takes it for a *
                flush()
                start, self.i = self.i, self.i + 1
                self.tokens(inside=True, plain=True)
                parts.append(("pattern", self.s[start:self.i]))
                continue
            if c in " \t\n;&|()":
                break
            if c in "<>":
                if self.s.startswith("(", self.i + 1):
                    flush()
                    self.i += 1
                    parts.append(("from" if c == "<" else "into", self.script()))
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
                part = [("sub", self.backtick(True))] if c == "`" else self.dollar(True)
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

    def backtick(self, quoted=False):
        """The script between two `. In double quotes, a \\" in it is a "."""
        self.i += 1
        buf = []
        while self.i < self.n:
            c, after = self.s[self.i], self.s[self.i + 1:self.i + 2]
            if c == "`":
                self.i += 1
                return "".join(buf)
            if c + after == '\\"' and self.mixed:
                self.fail("not every shell reads the quotes between its backticks alike")
            if c == "\\" and after and after in ("`\\$\"" if quoted else "`\\$"):
                buf.append(after)
                self.i += 2
            else:
                buf.append(c)
                self.i += 1
        self.fail("a backtick is never closed")

    def script(self):
        """The text inside a ( … ) with commands in it. Starts on the (."""
        start = self.i + 1
        if self.old:
            self.closed()
            return Cut(self.s[start:self.i - 1])
        self.i += 1
        self.tokens(inside=True)
        return self.s[start:self.i - 1]

    def closed(self):
        """Goes to the end of a ( … ) the way bash 3 does: to the ) that belongs to it by number. Only quotes and some comments hide one."""
        start, depth = self.i + 1, 0
        while self.i < self.n:
            c = self.s[self.i]
            if c == "'":
                self.i = self.s.find("'", self.i + 1) + 1 or self.fail("a quote is never closed")
            elif c == '"':
                self.i += 1
                self.double()
            elif c == "`":
                self.backtick()
            elif c == "$":
                self.dollar(False)
            elif c == "#" and (self.i == start or self.s[self.i - 1] in " \t\n"):
                self.i = self.s.find("\n", self.i) + 1 or self.n
            else:
                depth += {"(": 1, ")": -1}.get(c, 0)
                self.i += 1 + (c == "\\")
                if not depth:
                    return
        self.fail("a parenthesis is never closed")

    def array(self):
        """The text inside the ( … ) of a list. When there is a mistake in it, bash runs its next lines as commands."""
        self.i += 1
        start = self.i
        wrong = any(kind != "word" and value != "\n" for kind, value in self.tokens(inside=True, plain=True))
        if wrong and "\n" in self.s[start:]:
            self.fail("a list with a sign in it that does not belong there")
        return self.s[start:self.i - 1]

    def braces(self, quoted):
        """Where the ${ that begins here ends. Some shells count every { in it, and in double quotes some see no quote in a '."""
        m = SIMPLE.match(self.s, self.i)
        if m:
            return m.end()
        if self.s.startswith((" ", "\t", "\n", "|"), self.i + 2) or re.compile(r"\([^)]*e").match(self.s, self.i + 2):
            self.fail("some shells run what is in its ${ … }")
        ends = {self.brace(single, count) for single in {True, not quoted} for count in (0, 1)}
        if None in ends or re.search(r"[^\w}.,:/@%+=-]", self.s[min(ends):max(ends)]):
            self.fail("not every shell sees where a ${ … } in it ends")
        return min(ends)

    def brace(self, single, count):
        """The end of a ${ … } in which a ' is a quote or not, and in which each { needs a } of its own (1) or not (0)."""
        start, depth = self.i, 1
        self.i += 2
        with contextlib.suppress(Unreadable):
            while self.i < self.n and depth:
                c = self.s[self.i]
                if c == "'" and single:
                    self.i = self.s.find("'", self.i + 1) + 1 or self.n + 1
                elif c == '"':
                    self.i += 1
                    self.double()
                elif c == "`":
                    self.backtick()
                elif c == "$":
                    self.dollar(not single)
                else:
                    depth += {"{": count, "}": -1}.get(c, 0)
                    self.i += 1 + (c == "\\")
        end, self.i = self.i, start
        return None if depth else end

    def dollar(self, quoted):
        """What follows a $. None when it is just a dollar sign."""
        begin = self.i, quoted
        if begin not in self.known:
            self.level += 1
            if self.level > DEEPEST:
                self.fail("commands are nested too deeply")
            self.known[begin] = self.expansion(quoted), self.i
            self.level -= 1
            self.work[0] += self.i - begin[0]
            if self.work[0] > MOST:
                self.fail("the command does too much to check")
        part, self.i = self.known[begin]
        return part

    def expansion(self, quoted):
        s, i = self.s, self.i
        nxt = s[i + 1] if i + 1 < self.n else ""
        if nxt == "(":
            self.i, end = i + 1, None
            if s.startswith("((", self.i):
                text, end = self.sum(), self.i
                if text is not None:                         # $(( arithmetic )) is a number, like $#
                    return [("var", "#", text, quoted)] + [("sub", x) for x in nested(text, self)]
                self.i = i + 1
            inner = self.script()
            if end not in (None, self.i) and not self.old:
                self.fail("not every shell sees where a $(( … ) … ) in it ends")
            return [("sub", inner)]
        if nxt == "{":
            self.i = self.braces(quoted)
            body = s[i + 2:self.i - 1]
            if "\\\n" in body and "'" not in body:
                body = body.replace("\\\n", "")
            m = HELD.match(body, len(body) > 1 and body[0] == "!")
            at = re.compile(r"\[[^\]$`]*\]|").match(body, m.end()) if m else None
            if m and m.start() == 0 and at.end() == len(body):
                return [("item" if at.group(0) not in ("", "[@]", "[*]") else "var", m.group(0), at.group(0) or None, quoted)]
            how = body[at.end():] if m else ""
            edit = [("edit", m.group(0), "!" * m.start() + how, quoted, at.group(0))] if m else [("var", "", None, quoted)]
            return edit + [("sub", x) for x in nested(body, self) if not re.match(r":?[-=+?]", how)]     # those are read with the word
        if nxt == "[":
            m = OLD_SUM.match(s, i) or self.fail("not every shell knows a $[ … ]")
            self.i = m.end()
            return [("var", "#", None, quoted)] + [("sub", x) for x in nested(m.group(0)[2:-1], self)]
        if nxt == "'" and not quoted:
            return [("lit", self.ansi_c(), True)]
        if nxt == '"' and not quoted:
            self.i += 2
            return self.double()
        m = NAME.match(s, i + 1)
        if m:
            self.i = m.end()
            more = MODIFIED.match(s, self.i)
            if more:
                self.i = more.end()
                return [("edit", m.group(0), more.group(0), quoted, "")]
            whole = "[@]" if s.startswith(("[@]", "[*]"), self.i) else None             # in zsh they mean the whole list
            self.i += 3 * bool(whole)
            if s.startswith("[", self.i) and not whole:                 # "$x[1]": for zsh an element of it, for others the text and then a [1]
                at = ELEMENT.match(s, self.i)
                self.i = at.end() if at else self.i
                return [("bare", m.group(0), at.group(0) if at else "", quoted)]
            if re.compile(r"\\\n\w").match(s, self.i):
                self.fail("a name goes on in the next line")
            return [("var", m.group(0), whole, quoted) + (True,) * (not quoted and s[self.i:self.i + 1] in ("{", ",", "}"))]
        m = FLAGGED.match(s, i + 1) if not quoted else None
        if m:
            self.i = m.end()
            return [("var", m.group(1), None, False)]
        if nxt and nxt in "0123456789@*#?$!-":
            self.i += 2
            return [("var", nxt, None, quoted)]
        if s.startswith("\\\n", i + 1):
            self.fail("a name goes on in the next line")
        self.i += 1
        return None

    def ansi_c(self):
        """$'…' with its escapes decoded, so \\x72\\x6d reads as rm."""
        m = re.compile(r"((?:[^'\\]|\\.)*)'", re.S).match(self.s, self.i + 2)
        if m is None:
            self.fail("a quote is never closed")
        self.i = m.end()
        text, ends, after = unescape(m.group(1)).partition("\0")
        if "\\x{" in m.group(1) or ends and (after or not ENDED.match(self.s, self.i)):
            self.fail("not every shell reads a \\0 or \\x{ in it alike")
        return text


def unescape(text, zero=False):
    """Characters written as \\x72, \\162 or \\n, the way $'…' and printf read them. `zero`: \\0162 is an r, as in a %b."""
    def character(m):
        code = m.group(1) or m.group(2) and m.group(2)[1:]
        if code or m.group(3):
            value = int(code, 16) if code else int(m.group(3), 8) & 0xFF
            return chr(value) if value < 0x110000 else "\ufffd"
        return chr(ord(m.group(4)) & 0x1F) if m.group(4) else ESCAPES.get(m.group(5), "\\" + m.group(5))
    return re.sub(r"\\(?:x([0-9a-fA-F]{1,2})|(u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8})|%s([0-7]{1,3})|c(.)|(.))" % ("0?" * zero), character, text, flags=re.S)


def nested(text, within=None):
    """The commands inside an expansion this reader does not evaluate."""
    return without_commands(text, within=within)[0]


def without_commands(text, value=None, within=None):
    """The commands in $( … ) and ` … `, and the text with … in their place. `value` is for a heredoc: it gives what a variable holds, or None."""
    out, rest, lx = [], [], Lexer(text, within=within)
    lx.mixed = True
    while lx.i < lx.n:
        start, c = lx.i, lx.s[lx.i]
        if c == "`":
            out.append(lx.backtick())
        elif text.startswith("$(", start):
            out += [part[1] for part in lx.dollar(True) if part[0] == "sub"]
        elif re.match(r"\$\{[ \t\n|]", text[start:start + 3]):
            lx.fail("some shells run what is in its ${ … }")
        elif value and c == "\\" and text[start + 1:start + 2] in ("$", "`", "\\"):
            lx.i += 2
            rest.append(text[start + 1])
            continue
        elif value and c == "$" and PLAIN.match(text, start):
            m = PLAIN.match(text, start)
            lx.i, held = m.end(), value(m.group(1) or m.group(2))
            rest.append(m.group(0) if held is None else held)
            continue
        else:
            lx.i += 1 + (c == "\\")
            rest.append(text[start:lx.i])
            continue
        rest.append(HOLE)
    return out, "".join(rest)


def readings(text):
    """The tokens of a script, up to where nobody can read on: a shell has run the lines before that by then. When bash 3 may be the one that runs
    it, also those that it sees, if they are others."""
    if "\r" in text:                          # a \\r is a character like any other, also at the end of a line: EOF\\r is not EOF
        lines = text.replace("\r\n", "\n")
        if outline(Lexer(text).tokens()) != outline(Lexer(lines).tokens()):
            raise Unreadable("its lines do not all end alike")
        text = lines
    lexer, broken = Lexer(text), None
    try:
        tokens = lexer.tokens()
    except Unreadable as exc:
        tokens, broken = lexer.lines[0][:lexer.lines[1]], exc
    yield tokens
    if broken or lexer.unclosed and not isinstance(text, Cut):               # a mistake here, but another shell may see its end
        raise broken or Unreadable("a ( … ) or a case is never closed")
    if AS_ON_MACOS and re.search(r"[$<>]\(", text) and re.search(r"#|<<|\bcase\b", text):
        lexer = Lexer(text, old=True)
        try:
            old = lexer.tokens()
        except Unreadable:
            old = lexer.lines[0][:lexer.lines[1]]
        if old != tokens[:len(old)]:
            yield old


def outline(tokens):
    """The kinds of these tokens, and the words that a shell may know."""
    return [(kind, value if kind == "op" else (literal(value) or "").rstrip("\r") if kind == "word" else None) for kind, value in tokens]


def whole_word(text, quoted):
    """The parts of a text that stands for one word, as after the :- in ${NAME:-…}."""
    if quoted:
        lexer = Lexer(re.sub(r'(?<!\\)"', "", text) + '"')
        lexer.mixed = True
        return lexer.double()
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

    return [longer_names(word) for word in words(marks_of(parts)) if word]          # an empty one disappears


def marks_of(parts):
    """These parts with every { } , and .. on its own."""
    return [m for p in parts for m in ([("lit", t, False) for t in re.split(r"([{},]|\.\.)", p[1]) if t] if unquoted(p) else [p])]


def longer_names(word):
    """Braces come before variables: $x{a,b} is $xa $xb. Nobody knows what is in a variable whose name grew like that."""
    return [("var", "", None, False) if p[0] == "var" and p[4:] and unquoted(after) and re.match(r"\w", after[1]) else p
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
    """What matched NAME=, NAME+= or NAME[key]= at the front of a word, the parts of the value, and those of the key that are no plain text; else
    None. In the match, these are a …"""
    text, key = "", []
    for k, p in enumerate(word):
        if k and p[0] != "lit" and "[" in text:
            key.append(p)                         # map[$x]=…
            text += HOLE
            continue
        if p[0] != "lit" or (k == 0 and p[2]):
            return None
        m = ASSIGN.match(text + p[1])
        if m and not p[2]:
            return m, [("lit", (text + p[1])[m.end():], False)] + list(word[k + 1:]), key
        text += p[1]
        if not re.match(r"[A-Za-z_][A-Za-z0-9_]*(?:\[|$)", text):
            return None
        if len(text) > 2_000:
            raise Unreadable("a name is too long")
    return None


def first_word(out, begin):
    """The first word of the command that begins at this token, but for the keywords that every shell knows."""
    words = [literal(value) if kind == "word" else None for kind, value in out[begin:begin + 99]]
    return next((w for w in words if w not in KEYWORDS - SOME_KNOW), None)


def begins_command(out):
    """After these tokens, would the next word be the name of a program?"""
    k = len(out)
    while k and out[k - 1][0] == "word" and literal(out[k - 1][1]) in RESERVED:
        k -= 1
        if len(out) - k > 99:
            raise Unreadable("a row of keywords is too long")
    if k > 1 and out[k - 1][0] == out[k - 2][0] == "word" and literal(out[k - 2][1]) == "function":            # function NAME {
        return True
    return not k or out[k - 1][0] in ("test", "sum") or out[k - 1][0] == "op" and out[k - 1][1] not in TAKES_WORD


def group_end(tokens, k):
    """Where the script goes on after the { … }, ( … ), if … fi and so on that begins at token k; k itself when none does."""
    opened, begins, pattern, name = [], True, None, False       # begins: a word here is a keyword or a program; pattern: as in Open
    for n in range(k, len(tokens)):
        kind, value = tokens[n]
        word = value if kind == "op" else literal(value) if kind == "word" and (begins or pattern is not None) else None
        if pattern is not None:
            if kind == "op" and word in ("(", ")") and (word == "(" or pattern):
                pattern += 1 if word == "(" else -1
            elif kind == "op" and word == ")":
                pattern, begins = None, True
            elif word == "esac":
                pattern, begins = None, True
                opened.pop()
                if not opened:
                    return n + 1
            continue
        if word in OPENERS or word in ("(", "case"):
            opened.append(word)
        elif not opened:
            return k
        elif word in CLOSERS or word == ")":
            opened.pop()
            if not opened:
                return n + 1
        if kind == "op" and (word == "in" or word in NEXT and opened[-1:] == ["case"]):
            pattern = 0
        begins = kind == "op" and value not in TAKES_WORD or word in RESERVED or name       # function NAME {
        name = word == "function"
    return len(tokens)


def is_test(part, later):
    """x, -f x or x = y. After a || it must not begin with a program: a shell that does not know [[ would start it."""
    head = "".join(p[1] for p in part[0] if p[0] == "lit")
    if len(part) > 3 or later and (watched(head) or "/" in head):
        return False
    return len(part) == 1 or (re.fullmatch(r"-\w", head) is not None if len(part) == 2 else literal(part[1]) in COMPARES)
