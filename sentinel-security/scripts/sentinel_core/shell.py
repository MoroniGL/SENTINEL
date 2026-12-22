"""Reads a shell command into the programs it would run.

This is not a shell and does not try to be one. It answers: which programs
run, with which arguments, reading and writing which files. Whatever it cannot
work out it marks as dynamic, and whatever it cannot read raises Unreadable;
the rules then ask a person instead of guessing.
"""
from __future__ import annotations

import contextlib
import fnmatch
import itertools
import math
import os
import re

from .common import Pattern, is_within
from .lexer import (ASSIGN, CLOSERS, HELD, HOLE, KEYWORDS, MAX_CHOICES, NAME, OPENERS, PARAMETER, REDIRECTS, Lexer, Unreadable, assignment,
                    expand_braces, group_end, literal, nested, unescape, whole_word, without_commands)
from .programs import (CONTAINERS, INTERPRETERS, KEEP, KNOWN, LIBRARY_FROM_ENV, LINE_OPTIONS, LOADER, LONG_VALUES, NO_VALUE, ONE_OFF, ONLY_CHECKS,
                       PRIVILEGE, PROGRAM_IMAGES, PYTHONS, RUN_FROM_ENV, RUNNERS, SCRIPT_FROM_ENV, SCRIPTS_OF, SETS_ENV, SHELLS, SHELLS_OUT, SPECIAL,
                       STARTS_IN, STARTS_IN_C, TAKE_LINES, TOOL_HOME, VERSIONED, WRAPPERS, escapes, holds_command, program, watched)

MAX_COMMAND = 60_000
MAX_DEPTH = 8
MAX_RUNS = 800
MAX_COMMANDS = 16
MAX_TEXT = 1_000_000          # characters in everything one command is read as; a=$a$a doubles a text each time
MAX_WORK = 30_000             # texts of arguments, each as often as there are folders it may refer to, and five times for the rest
DECLARE = {"export", "declare", "local", "readonly", "typeset"}
MOVES = {"cd", "pushd", "popd"}
BUILTINS = set("trap eval alias hash read mapfile readarray getopts printf shift set unset exit return break continue".split())
PLAIN = set("echo printf test [ set expr cat grep egrep sed ls basename dirname mkdir rmdir ln cp mv rm touch".split())   # their words are texts
CODED = Pattern(r"\\(?:0(?!33)|[1-7][0-7]|x(?!1[bB])|[uUc])")     # in an echo: every shell reads these in its own way
GLOB = Pattern(r"[*?\[]")
CUT = "\x1f"                  # inside the reader: where the shell cuts the text of a variable into words
OUTPUT = "/dev/fd/" + HOLE     # a file with what a program prints: <(…)
STDIN = Pattern(r"-|/dev/stdin|/(?:dev|proc/self)/fd/\d+")


class Arg:
    """One argument: its text (every possible one, if a variable has several values)."""
    __slots__ = ("texts", "dynamic", "glob")

    def __init__(self, texts, dynamic=False, glob=False):
        self.texts = texts if isinstance(texts, list) else [texts]
        self.dynamic, self.glob = dynamic, glob

    @property
    def text(self):
        return self.texts[0]

    def __repr__(self):
        return "Arg(%r%s%s)" % (self.texts if len(self.texts) > 1 else self.text, ", dynamic" * self.dynamic,
                                ", glob" * self.glob)


class Run:
    """One program the command would start."""
    __slots__ = ("prog", "args", "path", "dynamic", "reads", "others", "writes", "stdin", "pipe_from", "subs", "made", "sub",
                 "remote", "outer", "folder", "cwds", "env", "via", "upstream")

    def __init__(self, prog, args, path="", dynamic=False):
        self.prog, self.args, self.path, self.dynamic = prog, args, path, dynamic
        self.reads, self.writes = [], []     # redirect targets (Arg)
        self.others = []                     # files it is given in another way, as in 3< FILE
        self.stdin = None                    # literal text fed to it (heredoc, here-string)
        self.pipe_from = []                  # Runs whose output it reads
        self.subs = []                       # Runs inside its own arguments: $(…), `…`, <(…)
        self.made = []                       # Runs that computed the variables in its arguments: x=$(…); prog "$x"
        self.sub = False                     # runs inside $(…): its output becomes text of another command
        self.remote, self.outer = "", None   # "container" or "machine" when it does not run here, and the program that takes it there
        self.folder, self.cwds = None, []    # where it runs, if the command says so, and every folder that this may be, that one last
        self.env = {}
        self.via = None                      # the find or xargs that starts it, if any
        self.upstream = None

    def words(self):
        return [a.text for a in self.args]

    def like(self, prog, args, path=None):
        """Another program in the place of this one."""
        new = Run(prog, args, prog if path is None else path, self.dynamic)
        for name in ("reads", "others", "writes", "stdin", "pipe_from", "subs", "made", "sub", "remote", "outer", "folder", "cwds", "env", "via"):
            setattr(new, name, getattr(self, name))
        return new

    def behind(self):
        """The runs that what this one is given may come from, by id."""
        return {id(r): r for r in self.subs + self.made + [self.via] * (self.via is not None)}

    def feeds(self):
        """Every run whose output can reach this one, through pipes, $(…) or a variable. Ask only when all is read."""
        if self.upstream is None:
            self.upstream, seen, stack = [], {id(self)}, self.pipe_from + self.subs + self.made
            while stack:
                r = stack.pop()
                if id(r) not in seen:
                    seen.add(id(r))
                    self.upstream.append(r)
                    stack.extend(r.pipe_from + r.subs + r.made)
        return self.upstream

    @property
    def name(self):
        """The program without its version: python3.12 is python."""
        m = VERSIONED.fullmatch(self.prog)
        return m.group(1) if m else self.prog

    def __repr__(self):
        return "Run(%s %r)" % (self.prog, self.args)


# --------------------------------------------------------------------------
# Reading words
# --------------------------------------------------------------------------


def printed(run):
    """What echo or printf prints, when the command spells it out; else None. These are two texts when only some shells would decode
    the backslashes of an echo."""
    words = run.words()
    if run.name not in ("echo", "printf") or not words or any(a.dynamic or a.glob or len(a.texts) > 1 for a in run.args):
        return None
    if run.name == "printf":
        text = formatted(*words[words[0] == "--":]) if words[0] == "--" or not words[0].startswith("-") else None       # printf -v NAME
        return None if text is None else [text]
    text = " ".join(itertools.dropwhile(re.compile("-[neE]+").fullmatch, words))
    if CODED.search(text):
        return None
    return list(dict.fromkeys((text, re.sub(r"\\[abeEfnrtv\\]", lambda m: unescape(m.group()), text))))


def taken_in(prog, args, stdin):
    """{variable: text}: what read, mapfile and printf -v put in variables, when the command spells it out."""
    if prog == "printf":
        name = option_value(args, "v")
        words = [a.text for a in args if a is not name and a.text != "-v" and not (name and a.text == "-v" + name.text)]
        text = None if name is None or any(a.dynamic or len(a.texts) > 1 for a in args) else formatted(*words)
        return {} if text is None or not NAME.fullmatch(name.text) else {name.text: text}
    if prog == "getopts" or stdin is None or HOLE in stdin or "$" in stdin:
        return {}
    opts, names = options(args, "adinNptu" if prog == "read" else "dnOsuCc")
    names, array = [a.text for a in names if NAME.fullmatch(a.text)], [v.text for n, v in opts if n == "a" and v is not None and prog == "read"]
    lines = stdin.split("\n") if prog != "read" or any(n == "d" for n, _ in opts) else [stdin.split("\n")[0]]
    if prog != "read" or array:
        return {name: CUT + CUT.join(lines if prog != "read" else lines[0].split()) for name in (array or names or ["MAPFILE"])[:1]}
    if len(names) < 2:
        return {name: "\n".join(lines) for name in names or ["REPLY"]}
    fields = lines[0].split(None, len(names) - 1)
    return {name: fields[n] if n < len(fields) else "" for n, name in enumerate(names)}


def changed(text, how):
    """What ${NAME%.x}, ${NAME/a/b} or ${NAME:0:3} makes of a value; None for a form that this does not evaluate."""
    if CUT in text:                               # each element of an array, or some of them
        items = [t if how[:1] == ":" else changed(t, how) for t in text.split(CUT)]
        return None if None in items else CUT.join(items)
    if len(text) > 1000 or len(how) > 200 or re.search(r"[$`'\"\\]", how):
        return None
    m = re.fullmatch(r": ?(-?\d{1,4})(?:: ?(-?\d{1,4}))?", how)
    if m:
        rest = text[int(m.group(1)):]
        return rest if m.group(2) is None else rest[:int(m.group(2))]
    m = re.fullmatch(r"(%%?|##?)(.+)", how, re.S)
    if m:
        cuts = [n for n in range(len(text) + 1) if fnmatch.fnmatchcase(text[n:] if how[0] == "%" else text[:n], m.group(2))]
        n = (max if m.group(1) in ("%", "##") else min)(cuts, default=None)
        return text if n is None else text[:n] if how[0] == "%" else text[n:]
    m = re.fullmatch(r"/([/#%]?)([^/*?\[]+)(?:/(.*))?", how, re.S)
    if m:
        kind, old, new = m.group(1), m.group(2), m.group(3) or ""
        if kind in ("#", "%"):
            return new + text[len(old):] if kind == "#" and text.startswith(old) else text[:-len(old)] + new if kind == "%" and text.endswith(old) else text
        return text.replace(old, new, -1 if kind else 1)
    if how in ("^", ","):
        return (text[:1].upper() if how == "^" else text[:1].lower()) + text[1:]
    return {"^^": text.upper(), ",,": text.lower()}.get(how, text if re.fullmatch("@[A-Za-z]", how) else None)


def formatted(form="", *values):
    """What `printf FORM VALUES` prints; None for a conversion that this does not know."""
    if len(values) * len(form) > MAX_COMMAND:
        return None
    parts, values, out = re.split(r"(%.?)", form, flags=re.S), list(values), []
    while True:                                   # the format is used again until no value is left
        for n, part in enumerate(parts):
            if n % 2 == 0 or part == "%%":
                out.append(unescape(part) if n % 2 == 0 else "%")
                continue
            value = values.pop(0) if values else ""
            if part in ("%d", "%i") and re.fullmatch(r"-?\d+", value) or part == "%s":
                out.append(value)
            elif part == "%b":
                out.append(unescape(value, zero=True))
            else:
                return None
        if not values or not set(parts[1::2]) - {"%%"}:
            return "".join(out)


# --------------------------------------------------------------------------
# From words to runs
# --------------------------------------------------------------------------


def plain(arg):
    """An argument that is not cut into words."""
    return Arg([t.replace(CUT, " ") for t in arg.texts], arg.dynamic, arg.glob) if any(CUT in t for t in arg.texts) else arg


def pieces(arg):
    """For each text an argument may have, the words it is cut into."""
    marked = any(HOLE in t or "$" in t for t in arg.texts)           # then these show which words nobody knows
    return [[Arg(w, arg.dynamic and (not marked or HOLE in w or "$" in w), arg.glob) for w in t.split(CUT) if w or w == t] for t in arg.texts]


def commands(args, functions=()):
    """Every command these words can be: one for each text of the program, of a word that is cut into several, and of one that may be
    an option or a verb, because the rules look at all the texts of a file but only at the first one of these."""
    args = [Arg([t for t in a.texts if t] or [""], a.dynamic, a.glob) if "" in a.texts else a for a in args]          # "" is no file
    name = args[0].text if args else ""
    telling = re.compile("(?!)" if name in functions else "-.*" if name in PLAIN else r"[^\s/]+")
    choices = [pieces(a) if len(a.texts) > 1 and not k or any(CUT in t or len(a.texts) > 1 and telling.fullmatch(t) for t in a.texts) else [[a]]
               for k, a in enumerate(args)]
    if math.prod(map(len, choices)) > MAX_COMMANDS:         # each text once, and all of them together
        yield from ([word for words in choices for word in words[n % len(words)]] for n in range(max(map(len, choices))))
        choices = choices[:1] + [[[a] if len(many) == 1 or CUT not in "".join(a.texts) else [word for words in many for word in words]]
                                 for a, many in zip(args[1:], choices[1:])]
    for chosen in itertools.product(*choices):
        yield [word for words in chosen for word in words]


def joined(args, by=" "):
    """Each text that these arguments can be together: "a b" and "a c" for a and one that is b or c."""
    rows = max([len(a.texts) for a in args] or [1])
    return [by.join(a.texts[min(n, len(a.texts) - 1)] for a in args) for n in range(rows)]


def waiting(runs):
    """Those that read whatever is given to the group or function they are in."""
    return [r for r in runs if not (r.pipe_from or r.reads or r.stdin)]


def as_cat(run):
    """What a run is given, as the output of a cat."""
    cat = Run("cat", [], "cat")
    cat.reads, cat.stdin, cat.pipe_from, cat.subs = run.reads, run.stdin, run.pipe_from, run.subs
    return cat


class Branches:
    """Parts of a script of which only one runs, or none: which variables get their first value in each."""

    def __init__(self, reader):
        self.reader, self.start, self.names = reader, len(reader.fresh), []

    def next(self):
        """A part ends here. The others do not have what it set. One that leaves the script does not count."""
        names = self.reader.perhaps(self.start)
        self.names += [] if self.reader.gone else [names]
        self.reader.gone = ""

    def end(self):
        """One of them always runs: a variable that each of them sets has a value."""
        always = set.intersection(*self.names) if self.names else set()
        self.reader.unsure -= always
        self.reader.fresh += always


class Group:
    """What is between ( and ), { and }, if and fi, do and done, or a whole script."""
    __slots__ = ("start", "given", "pipeline", "piped", "subshell", "branches", "complete", "chain", "places", "sure", "instead",
                 "again", "uses", "rounds", "earlier")

    def __init__(self, reader, given, subshell=False):
        self.start = len(reader.runs)
        self.given = self.pipeline = given        # the runs whose output it reads, and those whose output its next command reads
        self.piped = False                        # whether the current command is a part of a pipeline
        self.subshell = subshell                  # is it a ( … )?
        self.branches, self.complete = Branches(reader), False       # the parts of an if or a case, and whether there is an else
        self.chain = None                         # the parts of a && b || c
        self.places = [reader.place()] * 3        # how things were when this group, its current line and its current command began
        self.sure, self.instead = True, None      # did all before this command work, as in a && b? Where are we if `cd x || exit` goes on?
        self.again, self.uses, self.rounds = None, len(reader.uses), 0           # of a loop: where the next round begins, and which variables it uses
        self.earlier = None                       # what the variable of a for held before it


class Reader:
    """Walks a script in order and collects every program it would run."""

    def __init__(self, cwd, home, args=None, cwds=None):
        self.home, self.began = home, cwds or [cwd]                  # `began`: where the first command may run
        self.cwds = self.began                    # every folder that the next command may run in, the likely one last
        self.went, self.left = None, []           # where a cd that was just read leads for sure, if it works; the folders that others left
        self.strict = False                       # does the script end when a command fails?
        self.only_words = lambda run: False       # is this a program that starts nothing of what it is given?
        self.name = Arg("$0", True)               # what $0 is
        self.here = cwd, cwd, ()                  # the current folder, where `cd -` leads, and what pushd remembers
        self.env = {"HOME": [home], "PWD": [cwd]} if cwd else {"HOME": [home]}
        self.exported = {}                        # what later programs find in their environment
        self.unknown = set()                      # variables that hold something computed
        self.unsure = set()                       # those that got their value in code that may not have run
        self.fresh = []                           # those that got their first value in what is being read, in this order
        self.gone = ""                            # the exit, return, break or continue that was read: nothing after it runs
        self.uses = []                            # every variable that was used, and how many texts it had then
        self.made_by = {}                         # variable -> the runs that computed it, by id
        self.blanks = re.compile(r"^$|[ \t\n]+")  # where the shell cuts the text of a variable: at $IFS
        self.functions = {}                       # name -> the tokens of each definition of it
        self.called, self.active = set(), {}      # the functions that were called; those being read right now -> where in `uses` they began
        self.params = None if args is None else [args]              # what $1, $2, … of the function or shell that is being read may be
        self.locals = []                          # the names that these functions declared as local
        self.traps = []                           # what runs when the shell ends
        self.runs, self.passed, self.before = [], None, []          # before: the runs that the next command gets its input from
        self.size = self.words = 0
        # While one command is read: the runs in its arguments, those inside >( … ), which read what it
        # writes, and those that computed the variables it uses.
        self.collected, self.fed_by_it, self.used = [], [], {}

    def grow(self, characters=0):
        self.size += characters
        if self.size > MAX_TEXT or len(self.runs) > MAX_RUNS or self.words > MAX_WORK:
            raise Unreadable("the command does too much to check")

    def read(self, text, depth=0, sub=False):
        """The runs of a script."""
        if len(text) > MAX_COMMAND:
            raise Unreadable("the command is too long to check")
        if depth > MAX_DEPTH:
            raise Unreadable("commands are nested too deeply")
        self.grow(len(text))
        first = len(self.runs)
        self.walk(Lexer(text).tokens(), depth, sub, [])
        if not depth:
            self.leave(0)
            while self.functions.keys() - self.called:                # somebody may call these later
                self.call(Run(next(name for name in self.functions if name not in self.called), []), depth, sub, known=False)
        return self.runs[first:]

    def walk(self, tokens, depth, sub, given):
        """The runs of these tokens. `given`: the runs whose output they read; an `exec < file` changes that for what follows."""
        first, k, at = len(self.runs), 0, 0       # at: where the current command begins
        began = self.place()
        words, redirects, stdin, inner, into, used = [], [], None, [], [], {}
        group, outer = Group(self, given), []         # the innermost one that is open, and those around it
        closed = []          # the runs of a group that just ended, for a < or | after it
        label = False        # inside `case … in`, up to the ) of a pattern
        went = None          # the folders that the last command leads to, if it was a cd and works

        def value_of(parts):
            """An argument outside the words. What a $( … ) in it runs belongs to this command too."""
            with self.reading(inner, into, used):
                return plain(self.arg(parts, depth))

        def begin(subshell=False):
            nonlocal group
            outer.append(group)
            group = Group(self, group.pipeline, subshell)

        def end():
            """The runs of the group that ends here."""
            nonlocal group
            if group.earlier:                     # the loop may be in a branch that does not run
                name, texts, unknown = group.earlier
                self.env[name] = list(dict.fromkeys(self.env.get(name, []) + texts))[:MAX_CHOICES]
                self.unknown |= {name} if unknown else set()
            if group.subshell:
                self.back(group.places[0])
            elif group.complete:
                group.branches.end()
            self.maybe_in(group.places[0])
            runs = self.runs[group.start:]
            group = outer.pop()
            return runs

        def finish():
            """End one command. Everything it started (sudo's bash, xargs' rm) shares its input."""
            nonlocal words, redirects, stdin, inner, into, used, given, closed, at, went
            head, fails = None, False
            for n, w in enumerate(words, at):
                fails = fails or head == "!"
                head = literal(w)
                if head in OPENERS:
                    begin()
                    group.again = n + 1 if head in ("while", "until") else None
                    if head in ("for", "select") and n + 1 < at + len(words) and literal(words[n - at + 1]) in self.env:
                        name = literal(words[n - at + 1])
                        group.earlier = name, self.env[name], name in self.unknown
                elif head in CLOSERS and outer:
                    if head != "}":
                        group.branches.next()
                    closed = end()
                elif head in ("then", "do") and not group.branches.names and not group.rounds:
                    group.branches = Branches(self)            # the condition before it always runs
                    group.again = group.again or n
                elif head in ("else", "elif"):
                    self.go(group.places[0][0])
                    group.branches.next()
                    group.complete = head == "else"
                if head not in KEYWORDS and head not in CLOSERS:
                    break
            before = len(self.runs)
            with self.reading(inner, into, used):
                if closed and (stdin is not None or any(op in ("<", "<&") for op, _ in redirects)):
                    self.give(closed, redirects, stdin)
                    redirects, stdin = [r for r in redirects if r[0] not in ("<", "<&")], None
                self.went = None
                if words or redirects:
                    self.before = group.pipeline
                    self.simple(words, redirects, stdin, depth, sub)
                went = self.went if head in MOVES and head not in self.functions and not fails else None
                if head == "set" and not (outer or self.active or depth or group.chain or group.piped):
                    self.strict = stops(words, self.strict)
            made, gets = self.runs[before:], {id(r) for r in into}
            for run in into:                           # >( … ) reads what this command writes
                run.pipe_from = [r for r in made if id(r) not in gets] or group.pipeline
            for run in made:
                run.pipe_from = run.pipe_from or group.pipeline
            if made and made[-1].prog == "exec" and not made[-1].args and (made[-1].reads or made[-1].stdin):
                given = [as_cat(made[-1])]
            words, redirects, stdin, inner, into, used, at = [], [], None, [], [], {}, k
            return closed + made

        def define(word, start):
            """A function is read when it is called, for only then its arguments are known."""
            nonlocal k, at
            name = literal(word) or HOLE
            finish()                                   # the keywords before it
            while tokens[start:start + 1] == [("op", "\n")]:
                start += 1
            k = at = group_end(tokens, start)
            self.stands_for(name, tokens[start:k])

        while k < len(tokens):
            kind, value = tokens[k]
            k += 1
            if label:
                if kind == "word" and literal(value) == "esac":
                    label, closed = False, end()
                elif kind == "word":
                    group.complete = group.complete or literal(value) == "*"
                    value_of(value)                    # a $( … ) in a pattern still runs
                elif value == ")":
                    label, at = False, k
            elif kind == "word" and not words and outer and literal(value) == "done" and self.another_round(group):
                self.grow(20 * (k - group.again))
                k = at = group.again
            elif kind == "word":
                words.append(value)
                n = len(words) - 3
                if n >= 0 and literal(words[-1]) == "in" and literal(words[n]) == "case" and all(literal(w) in KEYWORDS for w in words[:n]):
                    value_of(words[-2])
                    words = words[:n]
                    finish()
                    begin()
                    label = True
                elif n >= -1 and literal(words[-2]) == "function" and all(literal(w) in KEYWORDS for w in words[:-2]):
                    word, words = words[-1], words[:-2]
                    define(word, k + 2 * (tokens[k:k + 2] == [("op", "("), ("op", ")")]))
            elif kind == "test":
                for w in value:
                    value_of(w)
            elif kind == "heredoc":
                stdin, quoted = value
                scripts, stdin = ([], stdin) if quoted else without_commands(stdin)
                for script in scripts:
                    inner.extend(self.aside(script, depth))
            elif kind == "sum":
                for script in nested(value):
                    inner.extend(self.aside(script, depth))
            elif value == "<<<":
                if k < len(tokens) and tokens[k][0] == "word":
                    stdin = "\n".join(value_of(tokens[k][1]).texts)
                    k += 1
            elif value in REDIRECTS:
                if k < len(tokens) and tokens[k][0] == "word":
                    redirects.append((value, value_of(tokens[k][1])))
                    k += 1
            elif value in ("|", "|&"):             # each part of a pipeline is a shell of its own
                group.pipeline, closed = finish() or group.pipeline, []
                self.go(group.places[2][0])
                self.cwds = group.places[2][3]
                group.piped = True
            elif value == "(" and words and tokens[k:k + 1] == [("op", ")")]:
                word, words = words[-1], words[:-1]
                define(word, k + 1)
            elif value == "(":
                finish()
                begin(subshell=True)
            elif value == ")":
                finish()
                if outer:
                    closed = end()
            else:
                ran = finish()
                if group.piped or value == "&":              # these run in shells of their own
                    self.back(group.places[2 - (value == "&")])
                    went = None
                if value in ("&&", "||"):         # only a NAME=value and a cd to where we are, or to a folder around it, never fail
                    if group.chain is None and (ran or value == "||" or not is_within(group.places[2][0][0], self.here[0])):
                        group.chain = Branches(self)
                    if value == "||":
                        group.chain.next()
                        group.instead, group.sure = (went, self.here) if went and group.sure else None, False
                        self.maybe_in(group.places[1])
                    elif went and group.sure:
                        self.cwds = went
                    group.places[2] = self.place()
                else:
                    if group.instead and self.gone:                       # cd x || exit
                        self.go(group.instead[1])
                        self.cwds = group.instead[0]
                    elif went and group.sure and self.strict and not (outer or self.active or depth):
                        self.cwds = went
                    else:
                        self.maybe_in(group.places[1])
                    group.sure, group.instead = True, None
                    if group.chain:
                        either = bool(group.chain.names)
                        group.chain.next()
                        if either:
                            group.chain.end()
                        group.chain = None
                    label = value in (";;", ";&", ";;&") and bool(outer)
                    if label:
                        self.go(group.places[0][0])
                        group.branches.next()
                    group.places[1:] = [self.place()] * 2
                group.pipeline, group.piped, closed = group.given or given, False, []
        finish()
        self.maybe_in(began)
        return self.runs[first:]

    def stands_for(self, name, tokens):
        """From here on this name is a function, or an alias. What it stood for before stays possible."""
        self.sets(name + "()")
        if tokens and tokens not in self.functions.setdefault(name, []):
            self.functions[name].append(tokens)

    def aside(self, script, depth, sub=True):
        """The runs of a $( … ), or of what a trap runs later: the next commands do not follow a cd in it."""
        place, first = self.place(), len(self.runs)
        self.read(script, depth + 1, sub)
        self.back(place)
        return self.runs[first:]

    def call(self, run, depth, sub, known=True):
        """The programs of a function when it is called like this. When it calls itself, nobody knows with what in the end."""
        starts = self.active.setdefault(run.prog, [])
        self.called.add(run.prog)
        if len(starts) == 2:
            return
        for name in self.late(starts[0]) if starts else ():
            self.anything(name)
        fresh, first = len(self.fresh), len(self.locals)
        with self.given(run, run.args if known and not starts else None):
            starts.append(len(self.uses))
            for tokens in self.functions[run.prog]:
                self.grow(20 * len(tokens))
                self.walk(tokens, depth + 1, sub, [as_cat(run)] if run.reads or run.stdin else self.before)
                self.gone = ""
            starts.pop()
            if not starts:
                del self.active[run.prog]
        self.unsure |= set(self.locals[first:]) & set(self.fresh[fresh:])            # these are gone
        del self.locals[first:]
        if run.prog + "()" in self.unsure:        # nobody knows whether there is such a function
            self.perhaps(fresh)

    @contextlib.contextmanager
    def given(self, run, args):
        """What is read here is a function or a shell that this run starts with these arguments; None when nobody knows them."""
        kept, start = (self.params, self.made_by.get("@", {}), self.before), len(self.uses)
        self.params, self.made_by["@"] = None if args is None else [args], run.behind()
        yield
        self.params, self.made_by["@"], self.before = kept
        self.uses[start:] = [use for use in self.uses[start:] if not PARAMETER.fullmatch(use[0])]

    def leave(self, start):
        """A shell ends here, and its traps run. By then its variables have all their values."""
        kept = self.params
        while len(self.traps) > start:
            script, depth, sub, params = self.traps.pop()
            self.params = None if params is None or kept is None else params + kept         # `exit` in a function runs it there
            self.aside(script, depth, sub)
        self.params = kept

    def late(self, start):
        """The variables that got another value after somebody used them since then. A counter is just another number."""
        return {name for name, known in self.uses[start:] if set(self.variable(name).texts) - known - {"$#"}}

    def another_round(self, group):
        """Must the body of a loop be read again? A variable that it uses may have got another value in it."""
        late = self.late(group.uses) if group.again and group.rounds < 2 and self.gone not in ("exit", "return", "break") else ()
        group.rounds, group.uses = group.rounds + 1, len(self.uses)
        for name in late:
            if PARAMETER.fullmatch(name):                      # `shift` in a loop
                self.shift()
            elif group.rounds == 2:                            # and so on: nobody knows what it will be
                self.anything(name)
        return bool(late)

    def place(self):
        """The folder, how many variables have got a value and how many traps there are, and all folders that this may be."""
        return self.here, len(self.fresh), len(self.traps), self.cwds

    def back(self, place):
        """What was read since then ran in another shell, or it runs later."""
        here, fresh, traps, cwds = place
        self.leave(traps)
        self.perhaps(fresh)
        self.go(here)
        self.cwds, self.gone = cwds, ""

    def maybe_in(self, place):
        """A cd since then may have failed, or it did not run."""
        self.cwds = [c for c in place[3] if c not in self.cwds] + self.cwds

    def perhaps(self, start):
        """The variables that got their first value since then may have none in what follows."""
        names = set(self.fresh[start:])
        del self.fresh[start:]
        self.unsure |= names
        return names

    def go(self, here):
        """Where the next commands run. The folders before it stay possible, until something shows that it worked."""
        self.here = here
        self.cwds = [c for c in self.cwds if c != here[0]] + [here[0]]
        for name, folder in zip(("PWD", "OLDPWD"), here):
            self.env.pop(name, None)
            if folder:
                self.env[name] = [folder]

    def give(self, runs, redirects, stdin):
        """What a group is fed, as in `{ bash; } < x`, reaches the programs in it as if a cat stood before it."""
        cat, own = Run("cat", [], "cat"), {id(r) for r in self.collected}
        self.attach(cat, [r for r in redirects if r[0] in ("<", "<&")], stdin)
        self.add(cat)
        for run in waiting(runs):
            if id(run) not in own:
                run.pipe_from = [cat]

    def passes_on(self, run):
        """Does another program of the command get what this one prints? Ask only when all is read."""
        if self.passed is None:
            self.passed = {id(x) for r in self.runs for x in r.pipe_from + r.subs + r.made}
        return id(run) in self.passed

    # -- expansions --------------------------------------------------------
    def arg(self, parts, depth, cut=False):
        """`cut`: mark in the texts where the shell would cut an unquoted variable into words. An array is always marked."""
        texts, tail, dynamic, glob, first = [""], [], False, False, True
        for p in parts:
            choices, unknown, stars = self.expand(p, first, depth, cut)
            dynamic, glob, first = dynamic or unknown, glob or stars, first and p[:2] == ("lit", "")
            if len(choices) == 1:
                tail.append(choices[0])
                continue
            texts, tail = [t + "".join(tail) + c for t in texts for c in choices], []
            if len(texts) > MAX_CHOICES:
                texts, dynamic = texts[:MAX_CHOICES] + [HOLE], True
            self.grow(sum(map(len, texts)))
        texts = [t + "".join(tail) for t in texts]
        self.grow(sum(map(len, texts)))
        return Arg(texts, dynamic, glob)

    def expand(self, part, first, depth, cut):
        """What a part of a word becomes: its possible texts, whether it may be another one, and whether a * or ? in it is a pattern.
        `first`: no text stands before it."""
        kind, value = part[:2]
        if kind == "lit":
            text, unknown = value, HOLE in value
            if first and not part[2] and text.startswith("~"):
                user = text[1:].split("/", 1)[0]
                if user in ("", "+"):
                    text = self.home + text[1:] if user == "" else (self.cwds[-1] or "/") + text[2:]
                else:
                    unknown = True
            return [text], unknown, not part[2] and GLOB.search(text) is not None
        if kind in ("var", "item", "edit"):
            held = self.edited(value, part[2], part[3], depth) if kind == "edit" else self.variable(value)
            self.uses.append((value, set(self.variable(value).texts)))
            self.used.update(self.made_by.get("@" if value == "0" or PARAMETER.fullmatch(value) else value, {}))
            texts = held.texts if first else [t.removeprefix(CUT) for t in held.texts]              # "x$@" is x$1 $2 $3
            if kind == "item":                    # one element may be any of them
                texts = list(dict.fromkeys(x for t in texts for x in t.split(CUT) if x or x == t)) or [""]
            if not cut or part[3]:
                return texts, held.dynamic, held.glob
            return [self.blanks.sub(CUT, t) for t in texts], held.dynamic, any(GLOB.search(t) for t in texts)
        if kind == "array":
            items = self.listed([word for kind, word in Lexer(value).tokens() if kind == "word"], depth)
            text = CUT + CUT.join(re.sub(r"^\[[^\]]*\]\+?=", "", a.text) for a in items)
            return [text], any(a.dynamic for a in items), any(a.glob for a in items)
        known = self.known_output(value) if kind == "sub" else None
        if known:
            return known, False, False
        made = self.aside(value, depth)
        self.collected.extend(made)
        if kind == "into":
            self.fed_by_it.extend(made)
        if kind == "sub" and re.fullmatch(r"\s*(?:echo|printf)\s[^$`;&|<>()#\n]*", value):
            texts = [t.rstrip("\n") for t in printed(made[0]) or [" "]]
            if not re.search(r"[\s*?\[]", "".join(texts)):          # $(echo .env) is just .env; a name in codes hides something
                return texts, re.search(r"\\[0-7xuU]", value) is not None, False
        return [OUTPUT if kind == "from" else HOLE], True, False

    def variable(self, name, default=None):
        """What a variable may hold. A text that nobody knows is written $NAME when it comes from outside this command, and
        $NAME… when something in the command computes it. `default`: the texts that stand there when it has no value."""
        more = default or []
        if name == "0":
            return self.name
        if PARAMETER.fullmatch(name):
            given = [Arg("$" + name, True)] if self.params is None else [self.parameter(name, args) for args in self.params]
            texts = list(dict.fromkeys([t for a in given for t in a.texts if t or default is None] + more)) or [""]
            return Arg(texts, any(a.dynamic for a in given), any(a.glob for a in given))
        known = self.env.get(name) if name else None
        if known is not None and name in self.unsure and default is None:
            known = list(dict.fromkeys(known + [self.home if name == "HOME" else ""]))
        if known is None and more:
            return Arg(more)
        unknown = name in self.unknown or not known
        if unknown and not any(HOLE in t or "$" in t for t in known or ()):
            known = (known or []) + ["$" + (name or "?") + HOLE * (name in self.unknown)]
        return Arg(known + more, unknown)

    def edited(self, name, how, quoted, depth):
        """${NAME…}: what a variable may hold with something done to it, or something else in its place."""
        held = self.variable(name)
        if how.startswith("!"):                   # ${!NAME}: the variable whose name it holds
            self.uses.append((name, set(held.texts)))
            found = [self.variable(t) for t in held.texts if HELD.fullmatch(t)]
            for t in held.texts:
                self.used.update(self.made_by.get(t, {}))
            held = Arg([t for a in found for t in a.texts] or ["$" + HOLE], held.dynamic or not found or any(a.dynamic for a in found))
            how = how[1:]
        m = re.match(r":?([-=+?])", how)
        if not m:
            after = [changed(t, how) for t in held.texts] if how else held.texts
            return Arg([b if b is not None else a for a, b in zip(held.texts, after)], held.dynamic or None in after, held.glob)
        instead = self.arg(whole_word(how[m.end():], quoted), depth)
        if m.group(1) == "+":                     # ${NAME:+this} when it has a value
            return Arg(list(dict.fromkeys([""] + instead.texts)), instead.dynamic, instead.glob)
        if m.group(1) == "?":                     # ${NAME:?} ends the script when it has none
            held = self.variable(name, [])
            return Arg([t for t in held.texts if t or how[0] != ":"] or ["$" + name], held.dynamic, held.glob)
        held = self.variable(name, instead.texts)                     # ${NAME:-this}, where the rest is a word of its own
        texts = [t for t in held.texts if t or how[0] != ":" or t in instead.texts]
        held = Arg(texts, instead.dynamic or held.dynamic and texts != instead.texts, held.glob or instead.glob)
        if m.group(1) == "=" and NAME.fullmatch(name):
            self.sets(name)
            self.env[name] = texts[:MAX_CHOICES]
            self.unknown |= {name} if held.dynamic else set()
        return held

    def shift(self, count=""):
        """$2 becomes $1, and so on; nobody knows how often when there is no number."""
        self.become([args[n:] for args in self.params or () for n in ([int(count)] if count.isdigit() else range(len(args) + 1))])

    def become(self, params):
        """The arguments of a function or shell change. What they were stays possible: this may be in a branch that does not run."""
        every = []
        for args in params + (self.params or []):
            every += [args] if args not in every else []
        self.params = every if self.params is not None and len(every) <= MAX_CHOICES else None

    def parameter(self, name, args):
        """$1, $@ or $* when these are the arguments."""
        if name in "@*":
            texts = [CUT + t for t in joined(args, CUT)] if name == "@" else joined(args)
            return Arg(texts, any(a.dynamic for a in args), any(a.glob for a in args))
        args = args[:int(name)]
        if any(a.dynamic or a.glob for a in args):             # it may be one word, or many
            return Arg("$" + name + HOLE, True)
        return args[-1] if len(args) == int(name) else Arg("")

    def listed(self, words, depth):
        """Every word that these can become: `for x in $list` goes over what the list holds."""
        return [word for w in words for one in expand_braces(w) for cut in pieces(self.arg(one, depth, True)) for word in cut]

    def known_output(self, script):
        """What a substitution gives, where that is harmless and predictable: every text it may be."""
        words = re.sub(r"\"?(?:\$TMPDIR|\$\{TMPDIR(?::-/tmp/?)?\})([\w./-]*)\"?", r"/tmp/\1", script).split()
        s = " ".join(words)
        if s in ("pwd", "pwd -P", "git rev-parse --show-toplevel"):
            return [self.cwds[-1]] if self.cwds[-1] else None
        if words[:1] == ["mktemp"] and ".." not in s and all(
                re.fullmatch(r"-[dqut]+|--suffix=[\w.-]+|[\w.-]+", w) or "XXX" in w and re.fullmatch(r"[\w./-]+", w) for w in words):
            return [words[-1] if words[-1].startswith("/") else "/tmp/sentinel-mktemp"]
        # $(which rm) is just rm, and $(command -v python3 || command -v python) is one of the two
        found = [re.fullmatch(r"(?:which|command -v|type -[pP]|echo) (['\"]?)([\w./:@+-]+)\1(?: 2> ?/dev/null)?|true", part)
                 for part in s.split(" || ")]
        if all(found) and found[0].group(2):
            return [m.group(2) for m in found if m.group(2)]
        if re.fullmatch(r"brew --prefix(?: [\w@.-]+)?|npm (?:root|bin|prefix)(?: -g)?|(?:yarn|pnpm) (?:global )?(?:bin|root)(?: -g)?"
                        r"|go env GO(?:PATH|BIN|ROOT)|gem env gemdir|xcode-select -p|rustc --print sysroot"
                        r"|/usr/libexec/java_home(?: -v ?[\w.]+)?", s):
            return ["/usr/local/lib/sentinel-tools"]       # some folder of tools, outside the project
        return None

    def assign(self, m, arg):
        """`m` matched NAME=, NAME+= or NAME[key]=."""
        name, texts, dynamic = m.group(1), arg.texts, arg.dynamic
        # Either branch of an if may have run, so earlier values stay possible.
        known = self.env.get(name, []) if name != "HOME" or name in self.unsure else []
        if m.group(0) != name + "=":
            before, array = self.variable(name).texts, "[" in m.group(0) or texts[0].startswith(CUT)
            self.uses.append((name, set(before)))
            dynamic = dynamic or not (known or array)
            texts = [k + CUT * ("[" in m.group(0)) + t for k in (before if known or not array else [""]) for t in texts]
        self.sets(name)
        texts = list(dict.fromkeys(texts + known))
        self.env[name] = texts[:MAX_CHOICES]
        if dynamic:
            self.computed(name)
        if len(texts) > MAX_CHOICES:
            self.anything(name)
        if name == "IFS":
            self.blanks = re.compile("^$|[ \\t\\n%s]+" % re.escape("".join(texts)))
        if name in RUN_FROM_ENV or name in SCRIPT_FROM_ENV or name in LIBRARY_FROM_ENV:
            self.export(name)                     # `set -a` exports without saying so

    def sets(self, name):
        """From here on this variable has a value."""
        if not self.env.get(name) or name in self.unsure or name == "HOME":
            self.fresh.append(name)
            self.unsure.discard(name)

    def anything(self, name):
        """This variable may hold anything from now on. The rules look at the first text, so that is the unknown one."""
        self.sets(name)
        self.computed(name)
        self.env[name] = ["$" + name + HOLE] + self.env.get(name, [])

    def computed(self, name):
        """This variable gets something that nobody can know before the command runs."""
        self.unknown.add(name)
        self.made_by[name] = {**self.made_by.get(name, {}), **{id(r): r for r in self.collected}, **self.used}

    def export(self, name):
        self.exported[name] = plain(self.variable(name))

    # -- simple commands ---------------------------------------------------
    @contextlib.contextmanager
    def reading(self, inner, into, used):
        """What is found in the arguments of one command belongs to that command."""
        outer = self.collected, self.fed_by_it, self.used
        self.collected, self.fed_by_it, self.used = inner, into, used
        try:
            yield
        finally:
            self.collected, self.fed_by_it, self.used = outer

    @contextlib.contextmanager
    def away(self, kind, outer):
        """What is read here runs in a container or on another machine, with folders of its own. `outer` takes it there."""
        before, here, cwds = len(self.runs), self.here, self.cwds
        start = option_value(outer.args, "w", "workdir") if outer.prog in CONTAINERS else None
        self.go((start.text if start is not None and not start.dynamic else None, None, ()))
        yield
        for r in self.runs[before:]:
            if not r.remote:
                r.remote, r.outer = kind, outer
        self.go(here)
        self.cwds = cwds

    def simple(self, words, redirects, stdin, depth, sub):
        k = 0
        while k < len(words) and literal(words[k]) in KEYWORDS and not (        # /usr/bin/time, with its options
                literal(words[k]) == "time" and k + 1 < len(words) and (literal(words[k + 1]) or "").startswith("-")):
            k += 1
        words = words[k:]
        head = literal(words[0]) if words else None
        if head in ("for", "select") and len(words) > 1:
            self.loop(literal(words[1]), words[3:] if len(words) > 2 and literal(words[2]) == "in" else [[("var", "@", None, True)]], depth)
        if head in CLOSERS or head in ("for", "select"):       # of for (( … )) the lexer took the rest
            words = []

        values = []
        for w in words:
            found = assignment(w)
            if not found:
                break
            values.append(found)
        words = [w for word in words[len(values):] for w in expand_braces(word)]           # an assignment keeps its braces
        if not words:
            special = []
            for m, parts in values:
                value = self.arg(parts, depth)
                self.assign(m, value)
                if m.group(1) in self.exported:
                    special.append(plain(Arg([m.group(1) + "=" + t for t in value.texts], value.dynamic)))
            self.only_redirects(special, redirects, stdin, sub)
            return
        env = {m.group(1): plain(self.arg(parts, depth)) for m, parts in values}
        if literal(words[0]) in DECLARE:
            self.declare([self.arg(w, depth) for w in words], redirects, stdin)
            return
        here = self.here
        for args in commands([self.arg(w, depth, True) for w in words], self.functions):
            self.grow(100)                        # each is work, whether it runs a program or not
            own = args[next((k for k, a in enumerate(args) if a.text not in ("builtin", "command", "--", "-p")), 0):]
            if not args:
                self.only_redirects([], redirects, stdin, sub)
            elif own[0].text in MOVES:
                self.change_folder(own, here, redirects, stdin, any(env["CDPATH"].texts if "CDPATH" in env else self.env.get("CDPATH", [])))
            elif own[0].text in DECLARE:          # builtin export X=…
                self.declare(own, redirects, stdin)
            else:
                run = self.launch(args, redirects, stdin, depth, sub, env)
                if args[0].text in self.functions:
                    self.call(run, depth, sub)

    def only_redirects(self, exports, redirects, stdin, sub):
        """No program: `> file` alone still truncates it, and $(< file) is what is in it."""
        if redirects or exports:
            run = Run("export" if exports else "", exports)
            self.attach(run, redirects, stdin)
            run.prog = "cat" if sub and run.reads else run.prog
            self.add(run)

    def loop(self, name, words, depth):
        """for NAME in WORDS."""
        values = self.listed(words, depth)
        if name:
            self.sets(name)
            self.unknown.discard(name)
            if not values or len(values) > MAX_CHOICES or any(v.dynamic or v.glob for v in values):
                self.computed(name)
            self.env[name] = [v.text for v in values[:MAX_CHOICES]]

    def declare(self, args, redirects, stdin):
        head = args[0].text
        for a in args[1:]:
            m = ASSIGN.match(a.text)
            if m:
                self.assign(m, Arg([t[m.end():] for t in a.texts], a.dynamic, a.glob))
            name = m.group(1) if m else a.text
            if name in self.env and head == "local" and not (m and self.active):          # outside of a function it does nothing
                self.unsure.add(name)
            if name in self.env and (head == "export" or any(re.fullmatch(r"-\w*x\w*", b.text) for b in args[1:])):
                self.export(name)
            self.locals += [name] if head != "export" else []
        run = Run(head, [plain(a) for a in args[1:]], head)
        self.attach(run, redirects, stdin)
        self.add(run)

    def change_folder(self, args, here, redirects=(), stdin=None, searches=False):
        """cd, pushd or popd. `searches`: there is a CDPATH, a list of folders in which it looks first."""
        prog, (base, back, stack), cwds = args[0].text, here, self.cwds
        to = next((a for a in args[1:] if a.text == "-" or not a.text.startswith("-")), None)
        if prog != "cd" and to is None and stack:           # popd goes back, and pushd alone goes to and fro
            back, stack = stack[-1], stack[:-1]
        if prog == "pushd":
            stack += (base,)
        went = []
        for t in to.texts if to else [self.home if prog == "cd" else "-"]:
            if t == "-":
                folder = back
            elif to and to.dynamic or base is None and not t.startswith("/") or searches and t[:1] not in ("/", "."):
                folder = None
            else:
                folder = os.path.normpath(os.path.join(base or "/", t))
            self.go((folder, base, stack))
            went.append(folder)
        if redirects or self.collected:
            run = Run(args[0].text, args[1:], args[0].text)
            self.attach(run, redirects, stdin)
            self.add(run)
        self.went = self.leads_to(args, to, went)
        if to is None and prog != "cd" or to and to.text == "-":
            self.cwds = [c for c in self.left if c not in self.cwds] + self.cwds
        self.left += [c for c in cwds if c not in self.left]

    def leads_to(self, args, to, folders):
        """Every folder in which we are once this cd has worked; None when nobody can say."""
        if to is None and args[0].text != "cd" or to and to.text == "-":              # back to where an earlier one came from, if that one worked
            folders = [c for c in self.left if c not in folders] + folders if self.left else [None]
        known = None not in folders and not (to and (to.dynamic or to.glob)) and len(args) == 1 + bool(to)        # no option, no second folder
        return folders if known and all(map(self.is_there, folders)) else None

    def is_there(self, folder):
        """Is this a folder, or does an earlier part of the command make it? Something unpacked there may be a link to another place."""
        return os.path.isdir(folder) or any(is_within(c, folder) for c in self.began if c) or any(
            r.prog == "mkdir" or r.prog == "git" and [a.text for a in r.args[:1]] == ["clone"]
            for r in self.runs if any(os.path.basename(folder) in re.split(r"[/:]|\.git$", t) for a in r.args for t in a.texts))

    def attach(self, run, redirects, stdin):
        for op, target in redirects:
            if op in (">&", "<&") and re.fullmatch(r"\d+|-", target.text):
                if op == ">&" or target.text in ("0", "-"):
                    continue
                target = Arg("/dev/fd/" + target.text)
            if op == "<" and re.fullmatch(r"/dev/stdin|/(?:dev|proc/self)/fd/0", target.text):
                continue                          # its input stays what it was
            (run.others if op == "3<" else run.reads if op in ("<", "<&") else run.writes).append(target)
        run.stdin = stdin

    def add(self, run):
        gets = {id(r) for r in self.fed_by_it}
        run.subs, run.made = [r for r in self.collected if id(r) not in gets], list(self.used.values())
        run.folder, run.cwds = self.here[0], self.cwds
        self.runs.append(run)
        self.words += sum(len(a.texts) for a in run.args) * (5 + len(self.cwds))
        self.grow()

    def launch(self, args, redirects, stdin, depth, sub, env=None, via=None):
        """One program and its arguments, seen through wrappers such as env, sudo or xargs. Returns its run."""
        if depth > MAX_DEPTH:
            raise Unreadable("commands are nested too deeply")
        head, rest = args[0], args[1:]
        dynamic = head.dynamic and not (len(head.texts) == 1 and TOOL_HOME.fullmatch(head.text))
        prog = head.text if dynamic else program(head.text)
        run = Run(prog, rest, head.text, dynamic or (head.glob and prog != "[") or len(head.texts) > 1)
        run.sub, run.env, run.via = sub, dict(self.exported, **(env or {})), via
        self.attach(run, redirects, stdin)
        again = dict(redirects=redirects, stdin=stdin, depth=depth + 1, sub=sub, env=env, via=via)

        def start(words):
            """The program at the front of these words, after NAME=value for its environment."""
            env, k = dict(again["env"] or {}), 0
            while k < len(words) and (prog in SETS_ENV or prog in PRIVILEGE) and ASSIGN.match(words[k].text):
                m = ASSIGN.match(words[k].text)
                env[m.group(1)] = Arg([t[m.end():] for t in words[k].texts], words[k].dynamic)
                k += 1
            words = words[k + (k < len(words) and words[k].text == "--"):]
            if words and re.search(r"\s", words[0].text.strip()):
                line(words[0])               # watch 'rm -rf x': the word is a whole command line
            elif words:
                self.launch(words, **dict(again, env=env))
            return bool(words)

        def line(arg):
            """A whole command line in one argument, as in sh -c."""
            self.launch([Arg("sh"), Arg("-c"), arg], **again)

        folder, place = starts_in(prog, rest), self.place()
        if folder:
            self.change_folder([Arg("cd"), folder], self.here)
        for value in option_values(rest, *LINE_OPTIONS.get(prog, ("", ""))):
            line(Arg([re.sub(r"^exec=", "", t) for t in value.texts], value.dynamic))
        if prog in SHELLS_OUT:
            for text in [t for a in rest for t in a.texts] + [stdin or ""]:
                for command in escapes(text.lstrip("+") if text.startswith("+") else text):
                    line(Arg(command))

        if prog in PRIVILEGE:
            self.add(run)
            short, long = PRIVILEGE[prog]
            inner = skip_options(rest, short, 0, long)
            command = option_value([a for a in rest if a.text != "--"], "c", "command") if prog in ("su", "runuser") else None
            if command is not None:
                line(command)
            elif prog in ("sudo", "doas", "pkexec", "run0"):
                start(inner)
            elif len(inner) > 1:
                start(inner[1:])
        elif prog in WRAPPERS:
            short, skip, long = WRAPPERS[prog]
            inner = skip_options(rest, short, skip, long)
            split = option_value(rest, "S", "split-string") if prog == "env" else None
            looks_up = prog == "command" and any(a.text in ("-v", "-V") for a in rest)
            if prog in KEEP or looks_up or not (inner or split):
                self.add(run)
            if split is not None:
                line(split)
            elif prog == "flock" and inner and inner[0].text in ("-c", "--command") and len(inner) > 1:
                line(inner[1])
            elif not looks_up and not start(inner) and prog not in KEEP and inner:
                self.add(run)
        elif LOADER.fullmatch(prog) and rest:
            start(skip_options(rest, "", 0, {"library-path", "preload", "audit", "argv0", "inhibit-rpath"}))
        elif prog in SHELLS or prog in ("source", "."):
            self.shell(run, stdin, depth, sub)
        elif prog in BUILTINS:
            self.add(run)
            self.builtin(run, depth, sub, line)
        elif prog in ("xargs", "parallel", "find", "fd", "fdfind"):
            self.add(run)
            texts = [stdin] if stdin is not None else printed(self.before[0]) if len(self.before) == 1 and not run.reads else None
            started, files = for_each(prog, rest, texts)
            run.reads = run.reads + files
            for inner in [words for many in started for words in commands(many)]:
                words = [Arg("sh"), Arg("-c")] + inner if re.search(r"\s", inner[0].text.strip()) else inner
                self.launch(words, **dict(again, stdin=None, via=run))
            if prog == "parallel" and not started:          # then every line of its input is a command
                self.launch([Arg("sh")], **dict(again, redirects=redirects + [("<", f) for f in files]))
        elif prog == "ssh" and rest:
            self.add(run)
            for value in option_values(rest, "o", ""):
                m = re.match(r"(?i)(?:proxy|local|knownhosts)command\s*[= ]\s*(.+)", value.text, re.S)
                if m and m.group(1).lower() != "none":
                    line(Arg(m.group(1), value.dynamic))
            after = over_ssh(rest)
            with self.away("machine", run):
                made = [r for text in joined(after) for r in self.read(text, depth + 1, sub)] if after else []
                if made and (stdin is not None or run.reads):
                    self.give(made, redirects, stdin)
        elif prog in CONTAINERS or prog in ("kubectl", "oc"):
            run.args, inner = in_container(prog, rest)
            self.add(run)
            if inner:
                with self.away("container", run):
                    self.launch(inner, **dict(again, redirects=[r for r in redirects if r[0] in ("<", "<&")]))
        elif prog == "git" and rest:
            self.add(run)
            for words in from_git(rest):
                start(words)
        else:
            self.add(run)
            if prog in RUNNERS or prog in ONE_OFF:
                self.runner(prog, rest, start)
            elif (prog not in KNOWN or prog in TAKE_LINES) and not self.only_words(run):
                self.unknown_program(prog, rest, start, line)
        if folder:
            self.back(place)
        return run

    def builtin(self, run, depth, sub, line):
        """What the shell's own commands do to it. `line` reads a text as a whole command line."""
        prog, rest = run.prog, run.args
        if prog == "trap" and rest:
            words = rest[rest[0].text == "--":]
            self.traps += [(t, depth, sub, self.params) for a in words[:1] for t in a.texts if not t.startswith("-")]
        elif prog == "eval":
            run.dynamic = run.dynamic or any(a.dynamic for a in rest)
            for text in joined(rest):
                if text != HOLE:                  # nothing in it can be read; the rules know it is dynamic
                    self.read(text, depth + 1, sub)
        elif prog in ("alias", "hash"):           # zsh knows aliases in scripts too; hash -p FILE NAME
            file = option_value(rest, "p")
            for a in positional(rest, "p"):
                if "=" in a.text:
                    cwds = self.cwds
                    line(Arg([t.partition("=")[2] for t in a.texts], a.dynamic))
                    self.cwds = cwds              # nothing of it runs here
                for name, eq, text in [t.partition("=") for t in a.texts] if file or "=" in a.text else ():
                    text = "command " * (text.split()[:1] == [name]) + text                # alias rm='rm -i' does not go round in circles
                    starts = Lexer(text).tokens() if eq else [("word", [("lit", file.text, True)])]
                    self.stands_for(name, starts + [("word", [("var", "@", None, True)])])
                    self.called.add(name)         # nobody has to call it
        elif prog in ("read", "mapfile", "readarray", "getopts", "printf"):
            known = taken_in(prog, rest, run.stdin)
            for name, text in known.items():
                self.sets(name)
                self.env[name] = list(dict.fromkeys([text] + self.env.get(name, [])))
            for a in rest if prog != "printf" else option_values(rest, "v", ""):
                if NAME.fullmatch(a.text) and a.text not in known:        # it puts what it reads or prints in a variable
                    self.anything(a.text)
                    self.made_by[a.text][id(run)] = run
        elif prog == "shift":
            self.shift(rest[0].text if rest else "1")
        elif prog == "set":
            words = shell_options(rest)[1]
            if words or rest and rest[-1].text == "--":            # `set --` alone leaves none
                self.become([words])
        elif prog == "unset":
            for a in rest:
                if NAME.fullmatch(a.text):
                    self.env.setdefault(a.text, [])
                    self.unsure.add(a.text)
                    if a.text in self.exported:
                        self.export(a.text)
        elif prog in ("exit", "return", "break", "continue"):
            self.gone = prog

    def shell(self, run, stdin, depth, sub):
        """The commands a shell is given with -c or on its input. The rules look up what is in a file."""
        self.add(run)
        kind, given = told(run.prog, run.args)
        run.dynamic = run.dynamic or kind == "code" and any(a.dynamic for a in given)
        with self.child(run, given if kind == "code" else []) if run.prog in SHELLS else contextlib.nullcontext():
            if kind == "code":
                made = [r for a in given for t in a.texts if t != HOLE for r in self.read(t, depth + 1, sub)]
                for r in waiting(made) if run.reads or stdin else ():       # sh -c 'sh' < x
                    r.pipe_from = [as_cat(run)]
            elif kind == "input" and stdin and stdin.strip() != HOLE:
                self.read(stdin, depth + 1, sub)

    def receive(self, run):
        """What a shell or a script that this run starts finds in its environment."""
        for name, a in run.env.items():           # the unknown one first: that is the one that the rules look at
            texts = self.env.get(name, [])
            self.sets(name)
            self.env[name] = list(dict.fromkeys(a.texts + texts if a.dynamic else texts + a.texts))
            if a.dynamic:
                self.unknown.add(name)
                self.made_by[name] = {**self.made_by.get(name, {}), **run.behind()}

    @contextlib.contextmanager
    def child(self, run, code):
        """Another shell starts in the same folder, with the variables of its environment. One that was set here without an
        export is empty there, unless it was in the environment before."""
        self.grow(len(self.env))
        kept, place = (self.exported, self.unsure, self.blanks, self.name), self.place()
        self.exported, self.unsure = dict(self.exported), self.unsure | self.env.keys() - run.env.keys() - {"HOME", "PWD", "OLDPWD"}
        self.receive(run)
        words = shell_options(run.args)[1]        # sh -c 'rm "$1"' name x, or sh -s x
        if code:
            words = words[1:]
            self.name = words[0] if words else Arg(run.path)
        with self.given(run, None if words and (words[0].dynamic or words[0].glob) else words[1:] if code else words):
            yield
            self.leave(place[2])
        self.exported, self.unsure, self.blanks, self.name = kept
        self.back(place)

    @staticmethod
    def runner(prog, rest, start):
        """poetry run X, npm exec X, npx X, and yarn X for the programs of a project's packages."""
        if prog in ONE_OFF:
            short, _, long = ONE_OFF[prog]
            start(skip_options(rest, short, 0, long))
            return
        verbs, short, skip, long = RUNNERS[prog]
        words = skip_options(rest, short, 0, long)
        if words and prog == "yarn" and words[0].text == "workspace":
            words = words[2:]
        if words and words[0].text in verbs:
            inner = skip_options(words[1:], short, skip, long)
            if inner:
                start(as_script(prog, {a.text for a in words[1:len(words) - len(inner)]}, inner))
            dashes = next((n for n, a in enumerate(inner) if a.text == "--"), None)
            if dashes is not None and prog in ("mise", "guix", "chamber"):         # mise exec node@20 python@3 -- cmd
                start(inner[dashes + 1:])
        elif words and prog == "bun" and words[0].text == "exec":
            start([Arg("sh"), Arg("-c")] + words[1:2])
        elif words and prog in ("yarn", "pnpm", "bun"):
            words = words[words[0].text == "run":]
            if words and program(words[0].text) in INTERPRETERS.keys() | {"rimraf", "shx", "trash"}:
                start(words)

    def unknown_program(self, prog, rest, start, line):
        """Nothing is known about this program: whatever it might start is judged as if it did."""
        found, read = 0, {id(a) for a in option_values(rest, *LINE_OPTIONS.get(prog, ("", "")))}
        for k, a in enumerate(rest):
            text = a.text.strip()
            if id(a) in read:
                continue
            if re.search(r"\s", text):
                if prog in TAKE_LINES or any(holds_command(t) for t in a.texts):
                    try:
                        line(Arg([t.replace("\\n", "\n") for t in a.texts], a.dynamic))
                    except Unreadable:
                        if prog in TAKE_LINES:
                            raise
                for t in a.texts:
                    for command in escapes(t):
                        line(Arg(command))
            else:
                word = text.partition("=")[2] if text.startswith("-") else text
                if word and watched(word):
                    found += 1
                    if found > 40:
                        raise Unreadable("it names too many programs")
                    start([Arg(word)] + rest[k + 1:])


def told(prog, args):
    """What an interpreter is told to run: ("code", texts), ("file", [script, …]), ("module", [name, …]), ("input", []) or
    ("nothing", []). Only the options before the first plain word are its own."""
    if prog in SHELLS - {"fish"} or prog in ("source", "."):
        return told_shell(args)
    letters, names, others, verbs = INTERPRETERS[prog]
    k = 0
    while k < len(args):
        text = args[k].text
        if text in verbs:                    # node watch x.js, streamlit run x.py
            verbs, k = (), k + 1
            continue
        if not re.match(r"-[^-]|--.", text):
            k += text == "--"
            break
        if re.fullmatch(ONLY_CHECKS.get(prog, "-"), text):
            return "nothing", []
        if text.startswith("--"):
            name = text[2:].partition("=")[0]
            holds_code, takes_next = name in names.split(), text[2:] in LONG_VALUES
        else:
            name = next((c for c in text[1:] if c in letters + others), "-")
            holds_code, takes_next = name in letters, text.find(name, 1) == len(text) - 1
        if holds_code:                       # node -pe is node -p -e
            return "code", list(option_values([Arg("-p") if a.text == "-pe" and "p" in letters else a for a in args[k:]], letters, names))
        if name == "m" and prog in PYTHONS:
            return "module", list(option_values(args[k:k + 2], "m", "")) + args[k + 1 + takes_next:]
        k += 1 + takes_next
    if prog == "deno" and args[k:k + 1] and args[k].text == "eval":
        return "code", skip_options(args[k + 1:])[:1]
    return ("file", args[k:]) if k < len(args) and not STDIN.fullmatch(args[k].text) else ("input", [])


def shell_options(args):
    """The letters that a shell, or its `set`, is given as options, and the words after them."""
    flags, k = set(), 0
    while k < len(args) and re.match(r"[-+].|-$", args[k].text):
        text = args[k].text
        k += 1
        if text in ("-", "--"):
            break
        if text.startswith("--"):
            k += text[2:] in LONG_VALUES
        else:
            flags |= set(text[1:]) if text[0] == "-" else set()
            k += len(re.findall("[oO]", text))             # -o pipefail, -O extglob
    return flags, args[k:]


def stops(words, before):
    """Does a script end when a command of it fails, after this `set`? `before`: did it until now?"""
    last = ""
    for text in [literal(w) or "" for w in words[1:]]:
        if text in ("-", "--"):
            break
        if text == "errexit" or re.fullmatch(r"[-+]\w*e\w*", text):
            before = (last if text == "errexit" else text).startswith("-")
        last = text
    return before


def told_shell(args):
    flags, words = shell_options(args)
    if "n" in flags and "i" not in flags:                  # it only checks how they are written
        return "nothing", []
    if "c" in flags:
        return "code", words[:1]
    return ("file", words) if words and "s" not in flags and not STDIN.fullmatch(words[0].text) else ("input", [])


def as_script(prog, flags, words):
    """`uv run x.py`, `coverage run -m x` and `rails runner x.rb` start a script by its name alone; here with its interpreter."""
    language, text = SCRIPTS_OF.get(prog), words[0].text
    if language and flags & {"-m", "--module"}:
        return [Arg(language), Arg("-m")] + words
    if prog == "rails" and re.search(r"[\s(;'\"`]", text):
        return [Arg(language), Arg("-e")] + words
    if language and (prog in ("coverage", "rails") or flags & {"-s", "--script", "--gui-script"} or re.search(r"^-$|://|\.(?:py|rb)$", text)):
        return [Arg(language)] + words
    return words


def over_ssh(args):
    """The words that `ssh HOST …` runs on the other machine. It takes options after the host too."""
    letters = "BbcDEeFIiJLlmOopQRSWw"
    return skip_options(skip_options(args, letters)[1:], letters)


def in_container(prog, args):
    """`docker exec NAME cmd`, `docker compose run SERVICE cmd` or `kubectl exec POD -- cmd`: the words before the command, and it."""
    if prog in ("kubectl", "oc"):
        n = next((k for k, a in enumerate(args) if a.text == "--"), len(args))
        return (args[:n], args[n + 1:]) if any(a.text in ("exec", "run", "debug") for a in args[:n]) else (args, [])
    general = "Hclfp", 0, {"host", "context", "config", "log-level", "file", "project-name", "profile", "env-file", "project-directory",
                           "parallel", "ansi", "progress"}
    words = skip_options(args, *general)
    while words and words[0].text in ("compose", "container"):
        words = skip_options(words[1:], *general)
    if not words or words[0].text not in ("exec", "run"):
        return args, []
    k = 1
    while k < len(words) and words[k].text.startswith("-"):
        text = words[k].text
        first = next((n for n in range(1, len(text)) if text[n] not in "ditPTq"), 0)          # -it stands alone; -e, -itu take a value
        k += 1 + ("=" not in text and text[2:] not in NO_VALUE if text.startswith("--") else first == len(text) - 1)
    own, name, inner = args[:len(args) - len(words) + k + 1], words[k:k + 1], words[k + 1:]
    entry = option_value(own, "\0", "entrypoint")
    image = program(re.split("[:@]", os.path.basename(name[0].text))[0]) if name else ""
    if entry is not None:
        inner = [entry] + inner
    elif words[0].text == "run" and (image in PROGRAM_IMAGES or watched(image) and not (inner and watched(inner[0].text))):         # curlimages/curl -d x
        inner = [Arg(image)] + inner
    return own, inner


def for_each(prog, args, texts):
    """The commands that xargs, parallel, find and fd start, with \u2026 where the input goes unless its texts are known, and the
    files that hold more of it."""
    unknown, out, files = Arg(HOLE, dynamic=True), [], []
    known = texts and not re.search(r"[\\'\"$%s]" % HOLE, "".join(texts))
    lines = [t for t in re.split(r"[\n\0]", "\n".join(texts)) if t.strip()] if known else []

    def fill(words, mark, value=unknown):
        """The words with a value where the mark is. A command line around an unknown one can still be read."""
        return [Arg([re.sub(mark, lambda _: v, t) for t in a.texts for v in value.texts],
                    a.dynamic or value.dynamic and not re.search(r"\s", a.text.strip()), a.glob) if re.search(mark, a.text) else a for a in words]

    if prog in ("find", "fd", "fdfind"):
        flags, mark = {"-x", "--exec", "-X", "--exec-batch"}, r"\{/{0,2}\.?\}"
        if prog == "find":
            flags, mark = {"-exec", "-execdir", "-ok", "-okdir"}, r"\{\}"
        for n, a in enumerate(args):
            if a.text in flags:
                end = next((j for j in range(n + 1, len(args)) if args[j].text in (";", "+")), len(args))
                words = args[n + 1:end]
                out.append(fill(words, mark) + [unknown] * (prog != "find" and not any(re.search(mark, w.text) for w in words)))
    elif prog == "xargs":
        inner = skip_options(args, "adEeILlnPs", 0, {"arg-file", "delimiter", "max-args", "max-lines", "max-procs", "max-chars", "process-slot-var"})
        files += option_values(args[:len(args) - len(inner)], "a", "arg-file")
        mark = option_value(args, "I", "replace")
        if mark is not None and mark.text:        # xargs -I{} cmd {}: the input goes where the mark is
            out.append(fill(inner, re.escape(mark.text), Arg(lines) if lines and not files else unknown))
        elif inner:
            in_parts = any(re.match(r"-[a-zA-Z0-9]*[nLl]|--max", a.text) for a in args[:len(args) - len(inner)])       # xargs -n2 mv
            out += [inner + [Arg(w) for t in lines for w in t.split()]] * bool(lines) + [inner + [unknown]] * (not lines or in_parts or bool(files))
    else:                                         # parallel cmd {} ::: a b :::: file
        inner = skip_options(args, *SPECIAL["parallel"])
        files += option_values(args[:len(args) - len(inner)], "a", "arg-file")
        cut = next((n for n, a in enumerate(inner) if a.text.startswith(":::")), len(inner))
        words, values, mark = inner[:cut], [], r"\{[^},]*\}"
        for a in inner[cut:]:
            if a.text.startswith(":::"):
                into = files if a.text.startswith("::::") else values
            else:
                into.append(a)
        if not words:
            return [[a] + [unknown] * bool(files) for a in values], files
        if not any(re.search(mark, a.text) for a in words):
            line = len(words) == 1 and " " in words[0].text
            words = [Arg([t + " {}" for t in words[0].texts], words[0].dynamic)] if line else words + [Arg("{}")]
        if len(values) > 20:                      # the rest as one argument that may be any of them
            values = values[:20] + [Arg([t for a in values[20:] for t in a.texts], any(a.dynamic for a in values[20:]))]
        values = values or [Arg(lines)] * bool(lines)
        out = [fill(words, mark, value) for value in values + [unknown] * (not values or bool(files))]
    return [words for words in out if words], files


def starts_in(prog, args):
    """Where this program starts another one, when its own options name a folder: env -C DIR, uv run --directory DIR."""
    if prog == "chroot":
        return Arg("/")
    row = WRAPPERS.get(prog) or ONE_OFF.get(prog) or SPECIAL.get(prog) or RUNNERS.get(prog, ())[1:]
    if not row:
        return None
    short, _, long = row
    words = skip_options(args, short, 0, long)
    if prog in RUNNERS:                           # uv --directory DIR run, and uv run --directory DIR
        words = skip_options(words[1:], short, 0, long)
    folders = list(option_values(args[:len(args) - len(words)], "C" * (prog in STARTS_IN_C), STARTS_IN))
    return Arg([t for a in folders for t in a.texts], any(a.dynamic for a in folders)) if folders else None


def from_git(args):
    """The commands git starts for someone: bisect run, rebase -x, submodule foreach, difftool -x, grep -O, --upload-pack."""
    short, _, long = SPECIAL["git"]
    words = positional(args, short, long)
    verb = words[0].text if words else ""
    names = [a.text for a in words]
    if verb == "bisect" and names[1:2] == ["run"]:
        yield words[2:]
    elif verb == "submodule" and "foreach" in names:
        n = next(i for i, a in enumerate(args) if a.text == "foreach")
        yield skip_options(args[n + 1:])
    short, long = {"rebase": ("x", "exec"), "difftool": ("x", "extcmd"), "grep": ("O", "open-files-in-pager")}.get(verb, ("", ""))
    for value in option_values(args, short, long + " upload-pack receive-pack"):
        yield [value]


def option_values(args, short, long):
    """Every value of these options; `short` holds letters, `long` names."""
    names = long.split()
    for k, a in enumerate(args):
        t = a.text
        if t == "--":
            return
        name, eq, _ = t[2:].partition("=") if t.startswith("--") else ("", "", "")
        if name and name in names:
            if eq:
                yield Arg([x.split("=", 1)[1] for x in a.texts if "=" in x], a.dynamic, a.glob)
            elif k + 1 < len(args):
                yield args[k + 1]
        elif short and t.startswith("-") and not t.startswith("--"):
            at = next((n for n in range(1, len(t)) if t[n] in short), None)
            if at is not None and (at == 1 or t[1:at].isalpha()):
                if at + 1 < len(t):
                    yield Arg([x[at + 1:] for x in a.texts], a.dynamic, a.glob)
                elif k + 1 < len(args):
                    yield args[k + 1]


def skip_options(args, takes_value="", skip=0, long_values=()):
    """The words after a wrapper's own options and its first `skip` plain words."""
    k = 0
    while k < len(args):
        t = args[k].text
        if t == "--":
            k += 1
            break
        if not t.startswith("-") or t == "-":
            break
        k += 1
        if t.startswith("--"):
            k += t[2:] in long_values
        elif next((n for n in range(1, len(t)) if t[n] in takes_value), 0) == len(t) - 1:
            k += 1
    return args[k + skip:]


def option_value(args, short, long=None):
    """Value of -x VALUE, -xVALUE, -abx VALUE, --long VALUE or --long=VALUE; else None."""
    for k, a in enumerate(args):
        t = a.text
        if t == "--":
            return None
        if long and t.startswith("--" + long + "="):
            return Arg([x.split("=", 1)[1] for x in a.texts if "=" in x], a.dynamic, a.glob)
        if long and t == "--" + long or re.fullmatch(r"-[A-Za-z]*" + short, t):
            return args[k + 1] if k + 1 < len(args) else None
        glued = re.match(r"-" + short + r"(?=[^A-Za-z-])", t)      # -I{}, -n1
        if glued:
            return Arg([x[glued.end():] for x in a.texts], a.dynamic, a.glob)
    return None


def options(args, takes_value="", long_values=()):
    """Split into [(name, Arg or None)] and plain words, reading short clusters (-sSLo file)."""
    opts, words, k = [], [], 0
    while k < len(args):
        a, t = args[k], args[k].text
        k += 1
        if t == "--":
            words.extend(args[k:])
            break
        if t.startswith("--") and len(t) > 2:
            name, eq, value = t[2:].partition("=")
            if eq:
                opts.append((name, Arg([x.partition("=")[2] for x in a.texts], a.dynamic, a.glob)))
            elif name in long_values and k < len(args):
                opts.append((name, args[k]))
                k += 1
            else:
                opts.append((name, None))
        elif t.startswith("-") and len(t) > 1:
            for j in range(1, len(t)):
                if t[j] in takes_value:
                    if j + 1 < len(t):
                        opts.append((t[j], Arg([x[j + 1:] for x in a.texts], a.dynamic, a.glob)))
                    elif k < len(args):
                        opts.append((t[j], args[k]))
                        k += 1
                    break
                opts.append((t[j], None))
        else:
            words.append(a)
    return opts, words


def positional(args, takes_value="", long_values=()):
    return options(args, takes_value, long_values)[1]
