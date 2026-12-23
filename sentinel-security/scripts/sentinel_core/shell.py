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
import shlex

from . import places
from .common import Pattern, is_within
from .lexer import (ASSIGN, CLOSERS, HELD, HOLE, KEYWORDS, MAX_CHOICES, NAME, NEXT, OPENERS, PARAMETER, REDIRECTS, RESERVED, VARIABLE, Lexer, Unreadable,
                    assignment, expand_braces, group_end, literal, nested, readings, unescape, whole_word, without_commands)
from .programs import (AROUND, CMAKE, CONSOLES, CONTAINERS, CUT_SHORT, CUT_VERBS, GROUPS, INTERPRETERS, KEEP, KNOWN, LIBRARY_FROM_ENV, LINE_OPTIONS, LOADER,
                       LONG_VALUES, NO_VALUE, ONE_OFF,
                       ONLY_CHECKS, OWN_OPTIONS, PRIVILEGE, PROGRAM_IMAGES, PYTHONS, RUN_FROM_ENV, RUNNERS, SAYS, SCRIPT_FROM_ENV, SCRIPTS_OF, SETS_ENV,
                       SHELLS, SHELLS_OUT, SPECIAL, STARTS_IN, STARTS_IN_C, TAKE_LINES, TOOL_HOME, VERSIONED, VI, WGET_LONG, WRAPPERS, escapes, held, holds_command,
                       program, says, started_by, watched)
from .editors import effects
from .sed import actions

MAX_COMMAND = 60_000
MAX_DEPTH = 8
MAX_RUNS = 800
MAX_COMMANDS = 16
BLANKS = re.compile(r"[ \t\n]+")
MAX_TEXT = 1_000_000          # characters in everything one command is read as; a=$a$a doubles a text each time
MAX_WORK = 30_000             # texts of arguments, each as often as there are folders it may refer to, and five times for the rest
DECLARE = {"export", "declare", "local", "readonly", "typeset"}
MOVES = {"cd", "pushd", "popd"}
RELINKS = {"ln", "gln", "mv", "cp", "rsync", "git"}              # after them, a name on the disk may lead to another place
BUILTINS = set("trap eval alias hash read mapfile readarray getopts printf shift set unset exit return break continue let".split())
# For these the shell keeps NAME=value in front of them, or their code sees it, like that of a function.
IN_THIS_SHELL = set(": . source eval exec export readonly return set shift times trap unset break continue".split())
KNOW_LISTS = {"bash", "rbash", "zsh", "source", "."}             # these have x=(a b) and declare; sh is often another shell
# These take a text for a number or for the name of a variable, and then the shell runs what is in its index: a[$(…)].
COMPUTES = {"[[", "test", "[", "let", "read", "unset", "printf", "mapfile", "readarray", "getopts"} | DECLARE
INDEXED = Pattern(r"(?<!\w)[A-Za-z_]\w*\[")
PROMPTS = {"PS0", "PS1", "PS2", "PS4", "PROMPT"}               # the shell runs what is in these when it shows them
COUNTED = Pattern(r"(?:\+\+|--)\s*([A-Za-z_]\w*)|(?<!\w)([A-Za-z_]\w*)(?:\[(?:[^\[\]]|\[[^\[\]]*\])*\])?\s*(?:\+\+|--|(?:[-+*/%&|^]|<<|>>)?=(?!=))")
PLAIN = set("echo printf test [ set expr cat grep egrep sed ls basename dirname mkdir rmdir ln cp mv rm touch".split())   # their words are texts
CODED = Pattern(r"\\(?:0(?!33)|[1-7][0-7]|x(?!1[bB])|[uUc])")     # in an echo: every shell reads these in its own way
GLOB = Pattern(r"[*?\[]")
CUT = "\x1f"                  # inside the reader: where the shell cuts the text of a variable into words
GAP, MIXED = "\x1d", "\x1e"   # in the text of a list: no element has this key; nobody knows which key each of them has
OUTPUT = "/dev/fd/" + HOLE     # a file with what a program prints: <(…)
STDIN = Pattern(r"-|/dev/stdin|/(?:dev|proc/self)/fd/\d+")
ITS_INPUT = Pattern(r"-|/dev/stdin|/(?:dev|proc/self)/fd/0")             # what `cat -` reads, and `cat` alone


class Arg:
    """One argument: its text (every possible one, if a variable has several values). `names`: all that nobody knows of it is which files
    a pattern stands for, as in `for d in packages/*; do rm -r "$d"`. `loose`: what nobody knows of it has no quotes, and may be no word at all."""
    __slots__ = ("texts", "dynamic", "glob", "names", "loose")

    def __init__(self, texts, dynamic=False, glob=False, names=False, loose=False):
        self.texts = texts if isinstance(texts, list) else [texts]
        self.dynamic, self.glob, self.names, self.loose = dynamic, glob, names, loose

    @property
    def text(self):
        return self.texts[0]

    def __repr__(self):
        return "Arg(%r%s%s)" % (self.texts if len(self.texts) > 1 else self.text, ", dynamic" * self.dynamic,
                                ", glob" * self.glob)


class Run:
    """One program the command would start."""
    __slots__ = ("prog", "args", "path", "dynamic", "reads", "others", "writes", "added", "stdin", "pipe_from", "subs", "made", "sub",
                 "remote", "outer", "folder", "cwds", "env", "via", "upstream")

    def __init__(self, prog, args, path="", dynamic=False):
        self.prog, self.args, self.path, self.dynamic = prog, args, path, dynamic
        self.reads, self.writes, self.added = [], [], []     # redirect targets (Arg); `added`: those of `writes` that keep what they hold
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
        for name in ("reads", "others", "writes", "added", "stdin", "pipe_from", "subs", "made", "sub", "remote", "outer", "folder", "cwds", "env", "via"):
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


NOWHERE = "/" + HOLE                                                           # stands for a folder that is only known when the command runs
SIFTS = {"grep", "egrep", "fgrep", "sort", "uniq", "head", "tail", "tac", "shuf", "cat"}             # they pass on some of the lines, as they are
TAKES_IN = {"read": "adinNptu", "mapfile": "dnOsuCc", "readarray": "dnOsuCc"}


# A day, a number, the name of a system, a commit or version of the project: nothing out of a file. And what changes such a text a little.
LITTLE = {"date": r"(?!-[a-zA-Z]*f|--fi).*", "seq": r".*", "nproc": r".*", "arch": r"", "uname": r"-[smpori]+", "lsb_release": r"-[csri]+",
          "dpkg": r"--print-architecture", "git": r"describe|rev-parse|HEAD|main|master|--(?:short|abbrev|tags|always|dirty|verify|abbrev-ref|match|exact-match)(?:=.*)?"}
TRIMS = {"tr": r".*", "cut": r"-.*|\S|\d[\d,-]*", "head": r"-.*|\d+", "tail": r"-.*|\+?\d+", "sed": r"-[Er]|s([^\w\s\\])(?:(?!\1).)*\1(?:(?!\1).)*\1[gIi\d]*"}


def says_little(runs):
    """Is all that these print a day, a number, the name of a system, or a commit or version of the project?"""
    return bool(runs) and all(
        not (r.remote or r.reads or r.stdin is not None or any(a.dynamic or a.glob or ".." in a.text for a in r.args)
             or "/" in r.path and not r.path.startswith(("/bin/", "/usr/bin/"))) and all(
            re.fullmatch((TRIMS if r.pipe_from else LITTLE).get(r.prog, "(?!)"), t, re.S) for t in r.words() or [""]) and (
            r.prog != "git" or r.words()[:1] in (["describe"], ["rev-parse"])) for r in runs)


def as_found(run):
    """Are the words that only the shell will know names that a find or fd came across, just as it prints them?"""
    def passes(r):
        if r.prog in ("find", "fd", "fdfind"):
            return not any(re.match(r"-(?:printf|ls|exec|ok|files0)|--(?:exec|format|list-details)|-[a-zA-Z]*[xXl]\b" if r.prog != "find" else
                                    r"-(?:printf|ls|exec|ok|files0)", a.text) for a in r.args)
        if r.prog in TAKES_IN:                   # of `read a b`, the second one begins somewhere in a name
            return len(positional(r.args, TAKES_IN[r.prog])) <= 1
        if not r.pipe_from or r.reads or r.stdin is not None:
            return False
        opts, words = options(r.args, "knmtSABCe", ("lines", "key", "regexp", "max-count"))
        names = {n for n, _ in opts}
        if r.prog == "tr":
            return [w.text for w in words] in (["\\n", "\\0"], ["\\n", "\\000"])
        return r.prog == "xargs" or r.prog in SIFTS and not names & {"o", "only-matching", "c", "count", "n" if r.prog.endswith("grep") or r.prog == "cat" else "", "f"} \
            and len(words) <= (r.prog.endswith("grep") and "e" not in names)
    if run.via is not None and run.via.prog in ("find", "fd", "fdfind"):          # find -exec rm {}, and nothing else computed the word
        return all(passes(r) for x in run.subs + run.made for r in [x] + x.feeds())
    seen = run.feeds()
    return any(r.prog in ("find", "fd", "fdfind") for r in seen) and all(map(passes, seen))


def path_told(runs):
    """The paths that $(dirname X), $(basename X), $(realpath X) or $(cd X && pwd) may give, when X is known; None for all else."""
    if not runs or any(r.remote or r.prog not in ("cd", "pwd", "dirname", "basename", "realpath", "readlink") or r.pipe_from
                       or any(a.dynamic or a.glob or len(a.texts) > 1 for a in r.args) for r in runs):
        return None
    inner, last = {id(x) for r in runs for x in r.subs}, runs[-1]              # that of "$(dirname "$0")" in cd "$(dirname "$0")" && pwd
    if sum(r.prog != "cd" and id(r) not in inner for r in runs) > 1:           # each of them prints something
        return None
    opts, words = options(last.args)
    names, words = {n for n, _ in opts}, [w.text for w in words]
    if last.prog == "pwd":
        return None if None in last.cwds else last.cwds
    if last.prog in ("dirname", "basename"):
        if names or len(words) != 1:
            return None
        text = words[0].rstrip("/") or "/"
        return [os.path.dirname(text) or "." if last.prog == "dirname" else os.path.basename(text) or "/"]
    if last.prog not in ("realpath", "readlink") or names - {"f", "e", "m",
                                                             "canonicalize"} or last.prog == "readlink" and not names or len(words) != 1:
        return None
    return None if None in last.cwds and not words[0].startswith("/") else [
        os.path.realpath(os.path.join(c or "/", words[0])) for c in dict.fromkeys(last.cwds)]


def taken_in(prog, args, stdin):
    """{variable: text}: what read, mapfile and printf -v put in variables, when the command spells it out."""
    if prog == "printf":
        name = option_value(args, "v")
        words = [a.text for a in args if a is not name and a.text != "-v" and not (name and a.text == "-v" + name.text)]
        text = None if name is None or any(a.dynamic or len(a.texts) > 1 for a in args) else formatted(*words)
        return {} if text is None or not NAME.fullmatch(name.text) else {name.text: text}
    if prog == "getopts" or stdin is None or HOLE in stdin or re.search(r"\$(?!\()", stdin):
        return {}
    opts, names = options(args, "adinNptu" if prog == "read" else "dnOsuCc")
    if {n for n, _ in opts} & set("dnNOsuCckqz") or "\\" in stdin and prog == "read" and not any(n == "r" for n, _ in opts):
        return {}                                 # it takes only a part, or takes something out
    names, array = [a.text for a in names], [v.text for n, v in opts if n == "a" and v is not None and prog == "read"]
    if not all(map(NAME.fullmatch, names + array)):
        return {}
    lines = stdin.split("\n") if prog != "read" else [stdin.split("\n")[0]]
    if prog != "read" or array:
        return {name: CUT + CUT.join(lines if prog != "read" else lines[0].split()) for name in (array or names or ["MAPFILE"])[:1]}
    if len(names) < 2:
        return {name: "\n".join(lines).strip(" \t\n") for name in names} or {"REPLY": "\n".join(lines)}
    fields = lines[0].strip(" \t").split(None, len(names) - 1)
    return {name: fields[n] if n < len(fields) else "" for n, name in enumerate(names)}


CUT_OUT = re.compile(r":(?!-) ?(-?\d{1,4}|(?=:))(?:: ?(-?\d{1,4}))?")
PART = re.compile(r"\[(-?\d{1,4})(?:,(-?\d{1,4}))?\]")
SURE = re.compile(r"(?:[\w\s./,:;@%+=*?-]|\[!?[\w.,/:@%+=-]+\])+")              # patterns that every shell reads alike
FEW = re.compile(r": ?(?:\d{0,4}: ?[1-8]|-[1-8](?:: ?\d{1,4})?)")            # ${KEY:0:4}, ${KEY: -4}


def elements(text):
    """{key: element} of a list. A text is the first element of one."""
    items = text.split(CUT)[1:] if text[:1] == CUT else [text] * bool(text)
    return {k: t for k, t in enumerate(items) if t not in (GAP, MIXED)}


def listing(places, sure=True):
    """The text of a list with {key: element}. `sure`: are these its keys?"""
    if sure and max(places, default=0) < 1000:
        return CUT + CUT.join(places.get(k, GAP) for k in range(max(places, default=-1) + 1))
    return CUT.join(["", MIXED] + [places[k] for k in sorted(places)])


def as_read(text):
    """What shells see of a list. bash passes over its gaps; zsh, which counts from 1, has an empty element there."""
    if GAP not in text and MIXED not in text:
        return [text]
    items = text.split(CUT)[1:]
    return [CUT + CUT.join(t for t in items if t not in (GAP, MIXED))] + [
        CUT + CUT.join("" if t == GAP else t for t in items[1:])] * (items[0] == GAP)


def one_of(text, index):
    """What ${NAME[index]} may be: any element of a list, none, or what zsh takes out of a text. That one counts from 1, and from the end
    with a -. `index`: "" when nobody knows it."""
    items = text.split(CUT)[1:] if CUT in text else [text]
    found, m = [x for x in items if x or x == text], PART.fullmatch(index)
    if m and (m.group(2) or CUT not in text):
        parts, first, last = items if CUT in text else text, int(m.group(1)), int(m.group(2) or m.group(1))
        some = parts[max(0, first - 1 if first > 0 else len(parts) + first if first else 0):last if last >= 0 else len(parts) + last + 1]
        found.append(some if CUT not in text else CUT + CUT.join(some))
    return found + [""] * (not m or m.group(2) is not None or not 0 < int(m.group(1)) < len(items))


def changed(text, how):
    """What ${NAME%.x}, ${NAME/a/b} or ${NAME:0:3} makes of a value; None for a form that this does not evaluate like every shell."""
    if CUT in text:                               # each element of an array
        items = [changed(t, how) for t in text.split(CUT)[1:]]
        return None if None in items or not text.startswith(CUT) else CUT + CUT.join(items)
    if len(text) > 1000 or len(how) > 200 or re.search(r"[$`'\"\\]", how):
        return None
    m = CUT_OUT.fullmatch(how)
    if m:                                         # not every shell knows a length below 0
        rest = text[int(m.group(1) or 0):]
        return None if (m.group(2) or "")[:1] == "-" else rest if m.group(2) is None else rest[:int(m.group(2))]
    m = re.fullmatch(r"(%%?|##?)(.+)", how, re.S)
    if m and not SURE.fullmatch(m.group(2)):
        return None                               # [[:digit:]], [^a], +(a|b), <1-9>
    if m:
        cuts = [n for n in range(len(text) + 1) if fnmatch.fnmatchcase(text[n:] if how[0] == "%" else text[:n], m.group(2))]
        n = (max if m.group(1) in ("%", "##") else min)(cuts, default=None)
        return text if n is None else text[:n] if how[0] == "%" else text[n:]
    m = re.fullmatch(r"/([/#%]?)([^/*?\[]*)(?:/(.*))?", how, re.S)
    if m:
        kind, old, new = m.group(1), m.group(2), m.group(3) or ""
        if re.search(r"^[#%]|[(<|~^]", old) or "&" in new or not old and kind not in ("#", "%"):
            return None
        if not old:                               # ${x/#/r} puts it in front
            return new + text if kind == "#" else text + new
        if kind in ("#", "%"):
            return new + text[len(old):] if kind == "#" and text.startswith(old) else text[:-len(old)] + new if kind == "%" and text.endswith(old) else text
        return text.replace(old, new, -1 if kind else 1)
    if how in ("^", ","):
        return (text[:1].upper() if how == "^" else text[:1].lower()) + text[1:]
    return {"^^": text.upper(), ",,": text.lower()}.get(how)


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


def in_index(texts):
    """What runs when the shell takes one of these texts for a number or the name of a variable: a[$(…)]."""
    found = []
    for t in texts:
        for m in INDEXED.finditer(t) if "$(" in t or "`" in t else ():
            index = t[m.end():max(t.find("]", m.end()), 0) or None]
            if "$(" in index or "`" in index:
                found.append(t[m.end():])
            if len(found) > 20:
                raise Unreadable("too many commands stand in an index")
    return [script for t in found for script in nested(t)]


def plain(arg):
    """An argument that is not cut into words."""
    texts = [t.replace(CUT + GAP, "").replace(CUT + MIXED, "").replace(CUT, " ") for t in arg.texts]
    return Arg(texts, arg.dynamic, arg.glob, arg.names) if any(CUT in t for t in arg.texts) else arg


def pieces(arg):
    """For each text an argument may have, the words it is cut into."""
    marked = any(HOLE in t or "$" in t for t in arg.texts)           # then these show which words nobody knows
    return [[Arg(w, arg.dynamic and (not marked or HOLE in w or "$" in w), arg.glob, arg.names, arg.loose) for w in t.split(CUT) if w or w == t] for t in arg.texts]


def commands(args, functions=()):
    """Every command these words can be: one for each text of the program, of a word that is cut into several, and of one that may be
    an option or a verb, because the rules look at all the texts of a file but only at the first one of these."""
    args = [Arg([t for t in a.texts if t] or [""], a.dynamic, a.glob, a.names) if "" in a.texts else a for a in args]          # "" is no file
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
    if math.prod(len(a.texts) for a in args) <= MAX_CHOICES:
        return [by.join(texts) for texts in itertools.product(*[a.texts for a in args])]
    rows = max(len(a.texts) for a in args)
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
        self.names = set()                        # those of them that hold a name that a pattern stands for, and nothing else
        self.unsure = set()                       # those that got their value in code that may not have run
        self.fresh = []                           # those that got their first value in what is being read, in this order
        self.gone = ""                            # the exit, return, break or continue that was read: nothing after it runs
        self.uses = []                            # every variable that was used, and how many texts it had then
        self.made_by = {}                         # variable -> the runs that computed it, by id
        self.blanks = [BLANKS]                    # where the shell may cut the text of a variable: at $IFS
        self.poor = False                         # is this for a shell that may know no lists and no `declare`, like sh?
        self.fed = False                          # was there a coproc? Then nobody knows what the programs that wait for something get
        self.numbered, self.given_texts = [], []  # the files and the texts that are to be read as /dev/fd/3 and so on
        self.functions = {}                       # name -> the tokens of each definition of it
        self.goes_on = set()                      # the aliases that end in a blank: the word after them may be one too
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
        for tokens in readings(text):
            self.walk(tokens, depth, sub, [])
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
        label = None         # inside `case … in`, up to the ) of a pattern: how many ( in it are open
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
                self.names -= {name} if unknown else set()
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
                self.fed = self.fed or head == "coproc"
                if head not in RESERVED:
                    break
            before = len(self.runs)
            fed = stdin is not None or any(op in ("<", "<&") for op, _ in redirects)
            if (stdin is not None) + sum(op in ("<", "<&") for op, _ in redirects) > 1:
                raise Unreadable("two things at once are the input of a program, and some shells read both")
            if self.fed and words and not (closed or group.pipeline or fed):
                stdin = HOLE
            with self.reading(inner, into, used):
                if closed and fed:
                    self.give(closed, redirects, stdin)
                    redirects, stdin = [r for r in redirects if r[0] not in ("<", "<&")], None
                self.went = None
                if words or redirects or stdin is not None:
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

        def nameless(start):
            """zsh: () { … } WORDS. It runs at once, with the words behind it."""
            nonlocal k, at, words
            finish()
            while tokens[start:start + 1] == [("op", "\n")]:
                start += 1
            k, name = group_end(tokens, start), "function %d" % len(self.functions)
            at = max(start, k - 1)
            if k > start:                              # and () COMMAND is just that command
                self.stands_for(name, tokens[start:k])
                words = [[("lit", name, True)]]

        while k < len(tokens):
            kind, value = tokens[k]
            k += 1
            if label is not None:
                if kind == "word" and literal(value) == "esac":
                    label, closed = None, end()
                elif kind == "word":
                    group.complete = group.complete or literal(value) == "*"
                    value_of(value)                    # a $( … ) in a pattern still runs
                elif value == "(" or value == ")" and label:
                    label += 1 if value == "(" else -1
                elif value == ")":
                    label, at = None, k
            elif kind == "word" and not words and outer and literal(value) == "done" and self.another_round(group):
                self.grow(20 * (k - group.again))
                k = at = group.again
            elif kind == "word":
                words.append(value)
                if len(words) > 1 and literal(words[-2]) == "function" and all(literal(w) in KEYWORDS for w in words[:-2]):
                    word, words = words[-1], words[:-2]
                    define(word, k + 2 * (tokens[k:k + 2] == [("op", "("), ("op", ")")]))
            elif kind == "test":
                for script in in_index([t for w in value for t in value_of(w).texts]):
                    inner.extend(self.aside(script, depth))
            elif kind == "heredoc":
                stdin, quoted = value
                scripts, stdin = ([], stdin) if quoted else without_commands(stdin, self.only)
                for script in scripts:
                    inner.extend(self.aside(script, depth))
            elif kind == "further":                    # 3<<EOF: for whoever reads /dev/fd/3
                scripts, text = ([], value[0]) if value[1] else without_commands(value[0], self.only)
                self.given_texts.append(text)
                for script in scripts:
                    inner.extend(self.aside(script, depth))
            elif kind == "sum":
                for script in nested(value) + self.in_sum(value):
                    inner.extend(self.aside(script, depth))
                self.counts(value)
                if words and literal(words[-1]) == "for":
                    finish()                           # zsh: for (( … )) COMMAND
            elif value == "in":                        # case WORD in
                value_of(words[-1])
                words = words[:-2]
                finish()
                begin()
                label = 0
            elif value in ("<<<", "3<<<"):
                if k < len(tokens) and tokens[k][0] == "word":
                    text = "\n".join(value_of(tokens[k][1]).texts)
                    if value == "<<<":
                        if stdin is not None:
                            raise Unreadable("two things at once are the input of a program, and some shells read both")
                        stdin = text
                    else:
                        self.given_texts.append(text)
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
            elif value == "(" and tokens[k:k + 1] == [("op", ")")]:
                nameless(k + 1)
            elif value == ";" and [literal(w) for w in words] == ["function"] and [(kind, literal(word)) for kind, word in tokens[k:k + 1]] == [("word", "{")]:
                words = []
                nameless(k)                            # function { … } WORDS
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
                    label = 0 if value in NEXT and outer else None
                    if label is not None:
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
        if run.prog in self.goes_on and run.args and run.args[0].text in self.functions:
            raise Unreadable("an alias in it ends in a blank, so the word behind it may be one too")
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
        texts, tail, dynamic, glob, first, loose = [""], [], False, False, True, False
        whole = sum(p[:2] != ("lit", "") for p in parts) == 1
        for p in parts:
            choices, unknown, stars = self.expand(p, first, depth, cut, whole)
            dynamic, glob, first = unknown if unknown is True else dynamic or unknown, glob or stars, first and p[:2] == ("lit", "")
            loose = loose or cut and unknown is True and p[3:4] != (True,)
            if len(choices) == 1:
                tail.append(choices[0])
                continue
            texts, tail = [t + "".join(tail) + c for t in texts for c in choices], []
            if len(texts) > MAX_CHOICES:
                texts, dynamic = texts[:MAX_CHOICES] + [HOLE], True
            self.grow(sum(map(len, texts)))
        texts = [t + "".join(tail) for t in texts]
        if cut and "" in texts and not any(p[2] if p[0] == "lit" else p[3:4] == (True,) for p in parts):
            texts = [t or CUT for t in texts]             # an empty $x alone is no word
        self.grow(sum(map(len, texts)))
        return Arg(texts, bool(dynamic), glob, dynamic == "names", loose)

    def expand(self, part, first, depth, cut, whole=False):
        """What a part of a word becomes: its possible texts, whether it may be another one ("names": only one that a pattern stands for), and
        whether a * or ? in it is a pattern. `first`: no text stands before it. `whole`: it is all of the word."""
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
        if kind in ("var", "item", "bare", "edit"):
            held = self.value(part, depth, cut)
            texts = held.texts if first else [t.removeprefix(CUT) for t in held.texts]              # "x$@" is x$1 $2 $3
            unknown = "names" if held.names else held.dynamic
            if not cut or part[3]:
                return texts, unknown, held.glob
            cuts = [b.sub(CUT, t) for t in texts for b in self.blanks]               # and zsh does not cut it
            return list(dict.fromkeys(cuts + texts)), unknown, any(GLOB.search(t) for t in texts)
        if kind == "pattern":                          # !(a|b)
            return ["*"], first, True
        if kind == "array":
            args = [self.arg(w, depth, True) for kind, word in Lexer(value).tokens(plain=True) if kind == "word" for w in expand_braces(word)]
            some = [pieces(a) for a in args]
            many = math.prod(map(len, some)) > MAX_CHOICES
            found = [[a for words in some for a in words[n % len(words)]] for n in range(MAX_CHOICES)] if many else [
                [a for words in chosen for a in words] for chosen in itertools.product(*some)]
            texts = list(dict.fromkeys(self.in_order([a.text for a in items]) for items in found))
            return texts, many or any(a.dynamic for a in args), any(a.glob for a in args)
        known = self.known_output(value) if kind == "sub" and (whole or not re.match(r"\s*(?:which|command|type)\b", value)) else None
        if known:
            return known, False, False
        made = self.aside(value, depth)
        self.collected.extend(made)
        if kind == "into":
            self.fed_by_it.extend(made)
        if kind == "sub" and re.fullmatch(r"\s*(?:echo|printf)\s[^$`;&|<>()#\n]*", value) and not {"echo", "printf"} & self.functions.keys():
            texts = [t.rstrip("\n") for t in printed(made[0]) or [" "]]
            if not re.search(r"[\s*?\[]", "".join(texts)):          # $(echo .env) is just .env; a name in codes hides something
                return texts, re.search(r"\\[0-7xuU]", value) is not None, False
        # What this command links or moves is not on the disk yet.
        moved = any(r.prog in RELINKS for r in self.runs) and any(r.prog in ("realpath", "readlink") for r in made)
        told_path = path_told(made) if kind == "sub" and not moved else None
        if told_path:
            return told_path, False, False
        return [OUTPUT if kind == "from" else HOLE], True, False

    def in_order(self, items):
        """The text of a list. Its elements may say where they stand: ([2]=c [0]=a b)."""
        told, last, places = [re.match(r"\[([^\]]*)\]\+?=", t) for t in items], -1, {}
        sure = all(m is None or re.fullmatch(r"\d{1,6}", m.group(1)) for m in told)
        for m, t in zip(told, items):
            last = int(m.group(1)) if sure and m else last + 1
            places[last] = t[m.end():] if m else t
        return listing(places, sure)

    def put(self, text, key, value, adds=False, had=True):
        """What a variable may hold after NAME[key]=value. zsh counts from 1, and in a text it puts this in the place of one letter.
        `had`: did the variable have a value?"""
        places, sure = elements(text), MIXED not in text and re.fullmatch(r"\d{1,6}", key)
        self.grow(len(text) + len(value))
        n = int(key) if sure else max(places, default=-1) + 1
        found = [listing({**places, n: places.get(n, "") * adds + value}, sure)]
        if sure and had and text[:1] != CUT and 0 < n <= len(text) + 1:
            found.append(text[:n - 1 + adds] + value + text[n:])
        elif sure and GAP not in text and 0 < n <= len(places):
            found.append(listing({**places, n - 1: places.get(n - 1, "") * adds + value}))
        return found

    def added(self, text, more):
        """What a variable may hold after NAME+=more. A text that is added to a list goes to its first element, but not in zsh."""
        if more[:1] != CUT and text[:1] != CUT:
            return [text + more]
        items = more.split(CUT)[more[:1] == CUT:]
        self.grow(len(text) + len(more))
        longer = [listing({**places, **dict(enumerate(items, max(places, default=-1) + 1))}, MIXED not in text + more)
                  for places in [elements(text)] + [{0: ""}] * (not text)]                      # is it empty, or does it have no value?
        return longer if more[:1] == CUT else self.put(text, "0", more, True)[:1] + longer

    def counts(self, text):
        """(( i++ )) or $(( i = 3 )): these variables hold another number now."""
        for before, behind in COUNTED.findall(text):
            self.assign(ASSIGN.match((before or behind) + "="), Arg("$#", True))

    def in_sum(self, text):
        """The commands in the values of the variables that stand in an index in this sum: bash 3.2, zsh and mksh read $x once more in a[$x]."""
        names = {braced or bare for braced, bare in VARIABLE.findall(text[text.index("["):][:2000])} if "[" in text else ()
        return [script for name in sorted(names) for t in self.variable(name).texts for script in nested(t)]

    def only(self, name):
        """The text of a variable that can hold no other, or None."""
        texts = self.env.get(name) or []
        plain = len(texts) == 1 and name not in self.unknown | self.unsure and not re.search("[%s%s$]" % (CUT, HOLE), texts[0])
        return texts[0] if plain else None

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
        return Arg(known + more, unknown, names=unknown and name in self.names and not more)

    def value(self, part, depth, cut):
        """What $NAME, ${NAME[N]} or ${NAME%x} may stand for."""
        kind, name, how, quoted = part[:4]
        index, one = None if name == "#" else part[4] if kind == "edit" else how, quoted and (name == "*" or "[*]" in part)       # "$*" is one word
        name = "@" if name == "*" else name
        whole, source = name == "@" or index in ("[@]", "[*]"), self.variable(name)

        def pick(held):
            if not whole and not index and kind != "bare":
                return self.first_too(held, quoted or not cut)
            texts = list(dict.fromkeys(x for t in held.texts for x in as_read(t)))
            if whole:
                return Arg(texts, held.dynamic, held.glob)
            texts = [x for t in texts for i in [index] * (not held.dynamic) + [""] * (held.dynamic or t not in held.texts) for x in one_of(t, i)]
            unsure = not PART.fullmatch(index) and any(len(t) > 1 and CUT not in t for t in held.texts)               # zsh takes one letter of a text
            others = [t + index for t in self.first_too(held, True).texts] if kind == "bare" else []
            return Arg(list(dict.fromkeys(others + texts)), held.dynamic or unsure, held.glob or kind == "bare")

        if name == "#" and how or kind == "edit" and re.match(r":(?![-=+?])|\[", how):          # $(( … )), ${x:N} and ${x[N]} with a sum for the N
            for script in self.in_sum(how[1:] if kind == "edit" else how):
                self.collected.extend(self.aside(script, depth))
        if name == "#" and how:
            self.counts(how)
            for word in re.findall(r"[A-Za-z_]\w{0,99}", how[:2000]):
                self.used.update(self.made_by.get(word, {}))
        held = self.edited(name, how, quoted, depth, pick, whole) if kind == "edit" else pick(source)
        self.uses.append((name, set(source.texts)))
        self.used.update(self.made_by.get("@" if name == "0" or PARAMETER.fullmatch(name) else name, {}))
        texts, dynamic = held.texts, held.dynamic or any(MIXED in t for t in source.texts)
        if one:
            texts = [t.removeprefix(CUT).replace(CUT, by) for t in texts for by in self.between()]
            if kind == "edit" and how[:1] in tuple("#%/^,"):              # zsh makes one word of a list before it changes it
                texts += [changed(t, how) or t for t in self.first_too(source, True).texts]
        if dynamic and not any(t.strip(CUT) for t in texts):               # an empty word would not show that something may be there
            texts = ["$" + name + HOLE] + texts
        return Arg(list(dict.fromkeys(texts)), dynamic, held.glob, held.names and not any(MIXED in t for t in source.texts))

    def first_too(self, held, joins):
        """$NAME for a list: its first element in bash, but in zsh all of them, and these are one word in quotes."""
        texts = []
        for t in held.texts:
            texts += [elements(t).get(0, "")] + as_read(t) * (not joins)
            texts += [seen[1:].replace(CUT, by) for seen in as_read(t) for by in self.between()] if joins and t[:1] == CUT else []
        return Arg(list(dict.fromkeys(texts)), held.dynamic, held.glob, held.names)

    def edited(self, name, how, quoted, depth, pick, whole):
        """${NAME…}: what a variable may hold with something done to it, or something else in its place. `pick` gives that part of what it
        holds which NAME or NAME[index] means. `whole`: is that all of a list?"""
        held = pick(self.variable(name))
        if how == ":" and name == "@":            # in ksh, that is $0 and all of them
            return Arg(["$0"], True)
        if CUT_OUT.fullmatch(how) and (whole or any(CUT in t for t in held.texts)):
            return self.some_of(name, how, whole)
        if how.startswith("!"):                   # ${!NAME}: the variable whose name it holds
            self.uses.append((name, set(held.texts)))
            found = [self.first_too(self.variable(t), True) for t in held.texts if HELD.fullmatch(t)]
            for t in held.texts:
                self.used.update(self.made_by.get(t, {}))
            held = Arg([t for a in found for t in a.texts] + [name] * self.poor or ["$" + HOLE], held.dynamic or not found or any(a.dynamic for a in found))
            how = how[1:]
        for script in [s for t in held.texts for s in nested(t)] if how == "@P" else ():
            self.collected.extend(self.aside(script, depth))
        m = re.match(r":?([-=+?])", how)
        if not m:
            # What nobody knows stays so when it is cut, but a few letters of it are not the value any more.
            unknown = (HOLE if FEW.fullmatch(how) else "") if held.dynamic and CUT_OUT.fullmatch(how) else None
            after = [changed(t, how) if unknown is None or t[:1] != "$" else unknown or t for t in held.texts] if how else held.texts
            texts = [b if b is not None else a for a, b in zip(held.texts, after)] + [""] * ("" in held.texts)               # it may have no value
            # ${d%/}, ${f##*/} or ${f%.old} does to every name what it does to a pattern that ends like this. Nobody can say that of the others.
            told = [t for t in held.texts if t[:1] != "$"]
            exact = not how or None not in after and not any("**" in t for t in told) and (
                how in ("%/", "%%/", "##*/", "#*/", "%/*", "%%/*") or re.fullmatch(r"%[\w./-]+", how) and all(t.endswith(how[1:]) for t in told))
            return Arg(list(dict.fromkeys(texts)), held.dynamic or None in after, held.glob, held.names and bool(exact))
        instead = self.arg(whole_word(how[m.end():], quoted), depth)
        if m.group(1) == "+":                     # ${NAME:+this} when it has a value
            return Arg(list(dict.fromkeys([""] + instead.texts)), instead.dynamic, instead.glob)
        if m.group(1) == "?":                     # ${NAME:?} ends the script when it has none
            held = pick(self.variable(name, []))
            return Arg([t for t in held.texts if t or how[0] != ":"] or ["$" + name], held.dynamic, held.glob)
        held = pick(self.variable(name, instead.texts))               # ${NAME:-this}, where the rest is a word of its own
        texts = [t for t in held.texts if t or how[0] != ":" or t in instead.texts]
        held = Arg(texts, instead.dynamic or held.dynamic and texts != instead.texts, held.glob or instead.glob)
        if m.group(1) == "=" and NAME.fullmatch(name):
            known = self.env.get(name, [])
            self.sets(name)
            self.env[name] = list(dict.fromkeys(texts + known + self.at_first(known, instead.texts)))[:MAX_CHOICES]
            self.unknown |= {name} if held.dynamic else set()
        return held

    def some_of(self, name, how, whole):
        """${@:2} or ${NAME[@]:0:3}: the elements of a list from this one on, or so many of them."""
        held, (first, many) = self.variable(name), CUT_OUT.fullmatch(how).groups()
        first, many, texts = int(first or 0), int(many) if many else None, []
        if (many or 0) < 0 or any(MIXED in t for t in held.texts):
            return Arg([x for t in held.texts for x in as_read(t)], True, held.glob)
        for t in held.texts:
            items = ["$0"] * (name == "@") + (t.split(CUT)[1:] if t[:1] == CUT else [t])                  # $0 is the first of ${@:0}
            for row in ([items] + [["" if x == GAP else x for x in items[1:]]] * (items[0] == GAP)) * (whole or t[:1] == CUT):
                begin = first if first >= 0 else len(row) + first
                texts.append(CUT + CUT.join([x for x in row[begin:] if x != GAP][:many] if begin >= 0 else []))
            if not whole or t[:1] != CUT or self.poor:                 # letters of a text, and some shells take them of "$*"
                texts.append(changed(" ".join(items[1:]) if name == "@" else elements(t).get(0, ""), how) or "")
                if self.poor and name == "@":                          # busybox does, and keeps the words of "$@" apart
                    texts.append(CUT + "\n".join(x.replace("\n", " ") for x in items[1:])[first:][:many].replace("\n", CUT))
        return Arg(list(dict.fromkeys(texts)), held.dynamic or name == "@" and not first, held.glob)

    def between(self):
        """What "$*" has between its words: the first character of $IFS."""
        held = self.env.get("IFS", [" "]) + [" "] * ("IFS" in self.unsure)
        return list(dict.fromkeys(t[:1] for t in held))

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
        """$1 or $@ when these are the arguments."""
        if name == "@":
            return Arg([CUT + t for t in joined(args, CUT)], any(a.dynamic for a in args), any(a.glob for a in args))
        args = args[:int(name)]
        if any(a.dynamic or a.glob for a in args):             # it may be one word, or many
            return Arg("$" + name + HOLE, True)
        return args[-1] if len(args) == int(name) else Arg("")

    def listed(self, words, depth):
        """Every word that these can become: `for x in $list` goes over what the list holds."""
        return [word for w in words for one in expand_braces(w) for cut in pieces(self.arg(one, depth, True)) for word in cut]

    def known_output(self, script):
        """What a substitution gives, where that is harmless and predictable: every text it may be."""
        if not {"which", "command", "type", "echo", "pwd", "git", "mktemp", "npm", "brew", "go", "true"}.isdisjoint(self.functions):
            return None
        words = re.sub(r"\"?(?:\$TMPDIR|\$\{TMPDIR(?::-/tmp/?)?\})([\w./-]*)\"?", r"/tmp/\1", script).split()
        s = " ".join(words)
        if s in ("pwd", "pwd -P", "git rev-parse --show-toplevel"):
            here = self.physical(self.cwds[-1]) if s == "pwd -P" and self.cwds[-1] else self.cwds[-1]
            return [here] if here else None
        if words[:1] == ["mktemp"] and ".." not in s and all(
                re.fullmatch(r"-[dqut]+|--suffix=[\w.-]+|[\w.-]+", w) or "XXX" in w and re.fullmatch(r"[\w./-]+", w) for w in words):
            return [words[-1] if words[-1].startswith("/") else "/tmp/sentinel-mktemp"]
        # $(which rm) is just rm, and $(command -v python3 || command -v python) is one of the two
        found = [re.fullmatch(r"(?:which|command -v|type -[pP]|echo) (['\"]?)([\w./:@+][\w./:@+-]*)\1(?: 2> ?/dev/null)?|true", part)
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
            dynamic, key, adds = dynamic or not (known or array), re.search(r"\[(.*)\]\+?=$", m.group(0), re.S), m.group(0).endswith("+=")
            texts = [new for k in (before if known or not array else [""]) for t in texts
                     for new in (self.put(k, key.group(1), t, adds, bool(known)) if key else self.added(k, t))]
        else:
            texts = texts + self.at_first(known, texts)
        self.sets(name)
        self.unsure |= {name} if self.poor and m.group(0) != name + "=" else set()
        texts = list(dict.fromkeys(texts + known))
        self.env[name] = texts[:MAX_CHOICES]
        if dynamic:
            self.computed(name)
        if len(texts) > MAX_CHOICES:
            self.anything(name)
        self.cuts(name)
        if name in RUN_FROM_ENV or name in SCRIPT_FROM_ENV or name in LIBRARY_FROM_ENV:
            self.export(name)                     # `set -a` exports without saying so

    def at_first(self, known, texts):
        """For bash, x=v changes only the first element of a list."""
        return [self.put(k, "0", t)[0] for k in known if k[:1] == CUT for t in texts if t[:1] != CUT]

    def cuts(self, name):
        """What follows from the value of a variable that means something to the shell itself."""
        if name == "IFS":
            self.blanks = [BLANKS] + [re.compile("[%s]+" % re.escape(t)) for t in self.env[name] if t]
        for script in [s for t in self.env[name] for s in nested(t)] if name in PROMPTS else ():
            self.aside(script, len(self.active))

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
        self.names.discard(name)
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
        start = option_value(outer.args, "w", "workdir", "aceEhHlmpuv") if outer.prog in CONTAINERS else None
        self.go((start.text if start is not None and not start.dynamic else None, None, ()))
        yield
        for r in self.runs[before:]:
            if not r.remote:
                r.remote, r.outer = kind, outer
        self.go(here)
        self.cwds = cwds

    def simple(self, words, redirects, stdin, depth, sub):
        k = 0
        while k < len(words) and literal(words[k]) in RESERVED and not (        # /usr/bin/time, with its options
                literal(words[k]) == "time" and k + 1 < len(words) and (literal(words[k + 1]) or "").startswith("-")):
            k += 1
        words = words[k:]
        head = literal(words[0]) if words else None
        if head in ("for", "select") and len(words) > 1:
            self.loop(literal(words[1]), words[3:] if len(words) > 2 and literal(words[2]) == "in" else [[("var", "@", None, True)]], depth)
        if head in ("for", "select"):              # of for (( … )) the lexer took the rest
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
            for m, parts, key in values:
                value = self.one(parts, depth)
                self.arg(key, depth)
                self.computes(value.texts, depth)
                self.assign(m, value)
                if m.group(1) in self.exported:
                    special.append(plain(Arg([m.group(1) + "=" + t for t in value.texts], value.dynamic)))
            self.only_redirects(special, redirects, stdin, sub)
            return
        env = {m.group(1): plain(self.arg(parts, depth)) for m, parts, _ in values}
        self.arg([p for _, _, key in values for p in key], depth)
        self.computes([t for a in env.values() for t in a.texts], depth)
        if literal(words[0]) in DECLARE:
            self.declare([self.one(w, depth) for w in words], redirects, stdin, env)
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
                self.declare(own, redirects, stdin, env)
            else:
                begin = len(self.fresh)
                if own[0].text in IN_THIS_SHELL or own[0].text in self.functions:
                    self.receive(env)
                own_values = set(self.fresh[begin:])
                self.computes([t for a in own[1:] for t in a.texts] if own[0].text in COMPUTES else (), depth)
                run = self.launch(args, redirects, stdin, depth, sub, env)
                if args[0].text in self.functions:
                    self.call(run, depth, sub)
                self.unsure |= own_values                 # some shells keep x in `x=1 eval …`

    def one(self, parts, depth):
        """A word that is not cut, as in x=$@. Only x=(…) is a list."""
        value = self.arg(parts, depth)
        if any(p[0] == "array" for p in parts) or not any(CUT in t for t in value.texts):
            return value
        return Arg([t.removeprefix(CUT).replace(CUT, by) for t in value.texts for by in self.between()][:MAX_CHOICES], value.dynamic, value.glob)

    def only_redirects(self, exports, redirects, stdin, sub):
        """No program: `> file` alone still truncates it, and $(< file) is what is in it. In zsh, < FILE is a cat, also elsewhere."""
        if redirects or exports or stdin is not None:
            run = Run("export" if exports else "", exports)
            self.attach(run, redirects, stdin)
            run.prog = "cat" if not exports and (run.reads or stdin is not None) else run.prog
            self.add(run)

    def computes(self, texts, depth):
        """Reads what runs when the shell takes one of these for a number or for the name of a variable."""
        for script in in_index(texts):
            self.collected.extend(self.aside(script, depth))

    def loop(self, name, words, depth):
        """for NAME in WORDS."""
        values = self.listed(words, depth)
        if name:
            self.sets(name)
            self.unknown.discard(name)
            if not values or len(values) > MAX_CHOICES or any(v.dynamic or v.glob for v in values):
                self.computed(name)
                self.names |= {name} if 0 < len(values) <= MAX_CHOICES and all(v.names or not v.dynamic for v in values) else set()
            texts = [v.text for v in values[:MAX_CHOICES]]
            self.env[name] = texts + self.at_first(self.env.get(name, []), texts)[:MAX_CHOICES]

    def declare(self, args, redirects, stdin, env):
        head, flags = args[0].text, "".join(b.text for b in args[1:] if re.fullmatch(r"[-+]\w+", b.text))
        poor = self.poor and head in ("declare", "typeset")
        self.receive(env)
        self.computes([t for a in args[1:] for t in a.texts], len(self.active))
        for a in args[1:]:
            m = ASSIGN.match(a.text)
            if m:
                self.assign(m, Arg([t[m.end():] for t in a.texts], a.dynamic, a.glob))
            name = m.group(1) if m else a.text
            if name in self.env and (poor or head == "local" and not (m and self.active)):          # outside of a function it does nothing
                self.unsure.add(name)
            if name in self.env and (head == "export" or any(re.fullmatch(r"-\w*x\w*", b.text) for b in args[1:])):
                self.export(name)
            if head == "export" and "n" in flags or re.search(r"\+\w*x", flags):
                self.exported.pop(name, None)
            elif NAME.fullmatch(name) and head != "export" and re.search("[luicnZLR]", flags):
                # Every value of it is changed, or it stands for another variable.
                for other in [name] + [t for t in self.variable(name).texts if "n" in flags and NAME.fullmatch(t)]:
                    self.anything(other)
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
                folder = os.path.join(base or "/", t)
                folder = self.physical(folder) if any(re.fullmatch(r"-[Pe@]*P[Pe@]*", a.text) for a in args[1:]) else os.path.normpath(folder)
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

    def physical(self, path):
        """The place that a path leads to, for `cd -P`; None when the command itself may change that."""
        changed = any(r.prog in RELINKS for r in self.runs)
        return None if changed else places.both_forms(places.straight(path) if "/../" in path + "/" else path)[-1]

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
            self.numbered += [target] if op == "3<" else []
            run.added += [target] if op in (">>", "&>>") else []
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
        prog = head.text if dynamic else started_by(head.text)
        rest = whole_verb(prog, whole_options(prog, no_dashes(rest) if prog in ("pip", "go", "R", "Rscript") else rest))
        rest, told_it = plain_options(prog, rest, self.variable)
        run = Run(prog, rest, head.text, dynamic or (head.glob and prog != "[") or len(head.texts) > 1)
        run.sub, run.via = sub, via
        run.env = {name: a for name, a in {**self.exported, **(env or {}), **told_it}.items() if a is not None}          # None: taken out by env -u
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

        def start_behind(own, inner, words=None):
            """The program after its own options, and one that may stand among them. `words` are `inner` with its interpreter."""
            other = misread(own, inner)
            if other:
                start(other)
            return start(words or inner)

        def line(arg):
            """A whole command line in one argument, as in sh -c."""
            self.launch([Arg("sh"), Arg("-c"), arg], **again)

        if prog == "env":
            again["env"] = {**(env or {}), **dict.fromkeys(taken_out(rest, self.exported))}
        folder, place = starts_in(prog, rest), self.place()
        if folder:
            self.change_folder([Arg("cd"), folder], self.here)
        for value in [*option_values(rest, *LINE_OPTIONS.get(prog, ("", ""))), *(old_letters(rest, "IF") if prog == "tar" else ())]:
            line(Arg([re.sub(r"^exec=", "", t) for t in value.texts], value.dynamic))
        for value in option_values(rest, "o", "") if prog in ("ssh", "scp", "sftp", "ssh-copy-id", "autossh", "sshfs") else ():
            m = re.match(r"(?i)(?:(?:proxy|local|knownhosts)command|ssh_command)\s*[= ]\s*(.+)", value.text, re.S)
            if m and m.group(1).lower() != "none":
                line(Arg(m.group(1), value.dynamic))
        for value in option_values(rest, "", "pre hostname-bin") if prog == "rg" else ():             # rg --pre CMD runs it on every file
            start([value] + positional(rest, "ABCEMTdefgjmrt", ("pre", "pre-glob", "glob", "iglob", "type", "type-not", "regexp", "file")) + [Arg("./*")])
        fed = [stdin] if stdin is not None else printed(self.before[0]) if len(self.before) == 1 and not run.reads else None       # its input
        if prog == "sed":
            scripts, programs, files = sed_script(rest)
            for letter, text in actions("\n".join([a.text for a in scripts] + (fed or []) * any(STDIN.fullmatch(a.text) for a in programs))):
                if text and letter in "es":
                    line(Arg(text, HOLE in text) if letter == "e" else Arg([text, text + HOLE], True))
                elif letter == "e":                         # each line that it reads is a command
                    self.launch([Arg("sh")] + files[:1], **again)
        lines = STARTS_LINES.get("awk" if prog.endswith("awk") else prog)
        if lines and any(lines.search(t) for a in rest for t in a.texts):
            words = [w for w in (positional(rest, "vFfile") if prog.endswith("awk") else script_options(prog, rest)[1]) if "=" not in w.text]
            self.launch([Arg("sh")] + words[prog.endswith("awk"):][:1], **again)
        for m in filter(None, (AROUND[prog].fullmatch(t) for t in [t for a in rest for t in a.texts] + (fed or []) if prog in AROUND)):
            more = " ".join(a.text.partition("=")[2] for a in rest if a.text.startswith("-Dexec.args="))
            line(Arg(m.group(1) + " " * bool(more) + more, HOLE in m.group()))
        begun = [c for text in [editor_commands(rest)] + (fed or []) for c in editor_starts(rest, text)] if prog in VI else []
        for command in dict.fromkeys(filter(None, begun)):
            line(Arg(command, HOLE in command))
        if None in begun:
            raise Unreadable("an editor is told to do too much")
        if prog in SHELLS_OUT:
            for command in dict.fromkeys(c for word in [t for a in rest for t in a.texts] + (fed or []) for text in held(word) for c in escapes(text)):
                if command not in begun:
                    line(Arg(command))

        if prog in PRIVILEGE:
            self.add(run)
            short, long = PRIVILEGE[prog]
            inner = skip_options(rest, short, 0, long)
            command = option_value([a for a in rest if a.text != "--"], "c", "command session-command", "gGsw") if prog in ("su", "runuser") else None
            if command is not None:
                line(command)
            elif prog in ("sudo", "doas", "pkexec", "run0"):
                start_behind(rest, inner)
            elif len(inner) > 1:
                start(inner[1:])
        elif prog in WRAPPERS:
            short, skip, long = WRAPPERS[prog]
            if prog == "setarch" and rest and rest[0].text[:1] == "-" or prog == "chrt" and not any(
                    a.text.isdigit() for a in skip_options(rest, short, 0, long)[:1]):
                skip = 0                                   # neither an architecture nor a priority
            inner = skip_options(rest, short, skip, long)
            split, after = split_string(rest) if prog == "env" else (None, [])
            looks_up = prog == "command" and any(re.fullmatch(r"-p*[vV][pvV]*", a.text) for a in rest[:len(rest) - len(inner)])
            if prog in KEEP or looks_up or not (inner or split):
                self.add(run)
            if split is not None:                          # env -S "-i sh -c" TEXT: more words for env, and those after it belong to the command
                for text in split.texts:
                    line(Arg(" ".join(["env"] + in_words(text) + ["'%s'" % a.text.replace("'", "'\\''") for a in after]), split.dynamic))
            elif prog == "flock" and inner and inner[0].text in ("-c", "--command") and len(inner) > 1:
                line(inner[1])
            elif not looks_up and not start_behind(rest, inner) and prog not in KEEP and inner:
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
            started, files = for_each(prog, rest, fed)
            run.reads = run.reads + files
            for inner in [words for many in started for words in commands(many)]:
                words = [Arg("sh"), Arg("-c")] + inner if re.search(r"\s", inner[0].text.strip()) else inner
                self.launch(words, **dict(again, stdin=None, via=run))
            if prog == "parallel" and not started:          # then every line of its input is a command
                self.launch([Arg("sh")], **dict(again, redirects=redirects + [("<", f) for f in files]))
        elif prog == "ssh" and rest:
            self.add(run)
            fed = stdin is not None or run.reads
            after = over_ssh(rest) or [Arg("sh")] * bool(fed or self.before)          # without a command, a shell there reads the input
            with self.away("machine", run):
                made = [r for text in joined(after) for r in self.read(text, depth + 1, sub)] if after else []
            if made and fed:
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
            opened = console(run)
            if opened:
                start(opened)
            elif prog in RUNNERS or prog in ONE_OFF:
                self.runner(prog, rest, start, start_behind)
            elif prog in ("just", "cmake", "ansible", "gcc", "g++", "cc", "clang"):
                self.named_by_option(prog, rest, start, line)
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
                    self.goes_on |= {name} if text[-1:] in (" ", "\t") else set()
                    text = "command " * (text.split()[:1] == [name]) + text                # alias rm='rm -i' does not go round in circles
                    starts = Lexer(text).tokens() if eq else [("word", [("lit", file.text, True)])]
                    self.stands_for(name, starts + [("word", [("var", "@", None, True)])])
                    self.called.add(name)         # nobody has to call it
        elif prog == "let":
            for t in [t for a in rest for t in a.texts]:
                self.counts(t)
        elif prog in ("read", "mapfile", "readarray", "getopts", "printf"):
            each = option_value(rest, "C", "", "dnOsuc") if prog in ("mapfile", "readarray") else None
            if each:                              # a command for every few lines
                line(each)
            known = taken_in(prog, rest, run.stdin) if prog == "printf" or not ("IFS" in run.env or self.env.get("IFS")) else {}
            for name, text in known.items():
                self.assign(ASSIGN.match(name + "="), Arg(text))
                self.unsure |= {name} if prog != "read" or text[:1] == CUT else set()             # not every shell knows this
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
                elif ASSIGN.match(a.text + "=") and a.text.partition("[")[0] in self.env:               # unset 'x[0]'
                    held = self.env[a.text.partition("[")[0]]
                    held[:] = [listing(elements(t), False) for t in held]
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

    def receive(self, env, behind=()):
        """What a shell, a script or a function finds in its environment. `behind`: the runs that computed something in it, by id."""
        for name, a in env.items():               # the unknown one first: that is the one that the rules look at
            texts = self.env.get(name, [])
            self.sets(name)
            self.env[name] = list(dict.fromkeys(a.texts + texts if a.dynamic else texts + a.texts))
            if a.dynamic:
                self.unknown.add(name)
                self.names.discard(name)
                self.made_by[name] = {**self.made_by.get(name, {}), **dict(behind or {**{id(r): r for r in self.collected}, **self.used})}
            self.cuts(name)

    @contextlib.contextmanager
    def child(self, run, code):
        """Another shell starts in the same folder, with the variables of its environment. One that was set here without an
        export is empty there, unless it was in the environment before."""
        self.grow(len(self.env))
        kept, place = (self.exported, self.unsure, self.blanks, self.name, self.poor), self.place()
        self.poor = run.prog not in KNOW_LISTS
        self.exported, self.unsure = dict(self.exported), self.unsure | self.env.keys() - run.env.keys() - {"HOME", "PWD", "OLDPWD"}
        self.receive(run.env, run.behind())
        words = shell_options(run.args, run.prog)[1]                  # sh -c 'rm "$1"' name x, or sh -s x
        if code:
            words = words[1:]
            self.name = words[0] if words else Arg(run.path)
        with self.given(run, None if words and (words[0].dynamic or words[0].glob) else words[1:] if code else words):
            yield
            self.leave(place[2])
        self.exported, self.unsure, self.blanks, self.name, self.poor = kept
        self.back(place)

    @staticmethod
    def runner(prog, rest, start, start_behind):
        """poetry run X, npm exec X, npx X, and yarn X for the programs of a project's packages."""
        if prog in ONE_OFF:
            short, _, long = ONE_OFF[prog]
            start_behind(rest, skip_options(rest, short, 0, long))
            return
        verbs, short, skip, long = RUNNERS[prog]
        group = next((k for k in first_words(rest) if rest[k].text in GROUPS.get(prog, ())), None)
        if group is not None:
            rest = skip_options(rest[group + 1:], short, GROUPS[prog][rest[group].text] - 1, long)
        words = skip_options(rest, short, 0, long)
        if words and words[0].text.split("@")[0] not in verbs:                # it may stand behind the value of an option that is not known here
            words = next((rest[k:] for k in first_words(rest) if rest[k].text.split("@")[0] in verbs), words)
        if words and words[0].text.split("@")[0] in verbs:
            inner = skip_options(words[1:], short, skip, long)
            if prog in ("corepack", "cargo"):                       # corepack yarn@4 dlx X, cargo watch -s X
                start([Arg(words[0].text.split("@")[0] if prog == "corepack" else "cargo-watch")] + words[1:])
            elif inner:
                start_behind(words[1:], inner, as_script(prog, {a.text for a in words[1:len(words) - len(inner)]}, inner))
            dashes = next((n for n, a in enumerate(inner) if a.text == "--"), None)
            if dashes and (prog in ("mise", "guix", "chamber") or words[0].text == "explore"):          # mise exec node@20 python@3 -- cmd
                start(inner[dashes + 1:])
            elif dashes and prog in ("npm", "composer"):            # npm exec rm -- -rf x is rm -rf x
                start(inner[:dashes] + inner[dashes + 1:])
        elif words and prog == "bun" and words[0].text == "exec":
            start([Arg("sh"), Arg("-c")] + skip_options(words[1:])[:1])
        elif words and prog in ("yarn", "pnpm", "bun"):
            words = skip_options(words[1:], short, 0, long) if words[0].text == "run" else words
            if words and program(words[0].text) in INTERPRETERS.keys() | {"rimraf", "shx", "trash"}:
                start(words)

    @staticmethod
    def named_by_option(prog, rest, start, line):
        """just --command X, cmake -E X, ansible localhost -a X, gcc -wrapper X,ARGUMENT."""
        texts = [a.text for a in rest]
        if prog == "ansible":
            if any(re.search(r"\blocalhost\b|^127\.|^(?:-c|--connection=)?local$", t) for t in texts):
                for a in option_values(rest, "a", "args"):
                    line(a)
            return
        for k in [k for k, t in enumerate(texts[:-1]) if t in {"just": ("-c", "--command"), "cmake": ("-E",)}.get(prog, ("-wrapper",))][:1]:
            words = rest[k + 1:]
            if prog == "cmake":
                words = [Arg(w) for w in CMAKE.get(words[0].text, words[0].text).split()] + words[1:]
            start(words if prog in ("just", "cmake") else [Arg(t, words[0].dynamic) for t in words[0].text.split(",")])

    def unknown_program(self, prog, rest, start, line):
        """Nothing is known about this program: whatever it might start is judged as if it did."""
        found, read = 0, {id(a) for a in option_values(rest, *LINE_OPTIONS.get(prog, ("", "")))}
        for k, a in enumerate(rest):
            text, before = a.text.strip(), rest[k - 1].text if k else ""
            if id(a) in read or prog not in TAKE_LINES and (SAYS.fullmatch(before) and "=" not in before or SAYS.fullmatch(text) or says(text)):
                continue
            if re.search(r"\s", text):
                values = [re.sub(r"^(?:--?[\w.-]+=|-[cex](?=[\w./~-]+\s))", "", t) for t in a.texts]          # --exec='rm x', -c'rm x'
                if prog in TAKE_LINES or any(holds_command(t) for t in values):
                    try:
                        line(Arg([t.replace("\\n", "\n") for t in values], a.dynamic))
                    except Unreadable:
                        if prog in TAKE_LINES:
                            raise
                for t in a.texts:
                    for command in escapes(t):
                        line(Arg(command))
            else:
                word = text.partition("=")[2] if text.startswith("-") else text
                # src/env and http://h/env are no programs, bin/env and ./env may be.
                if word and watched(word) and (not re.search(r"/.*/|[^./]/", word) or re.search(r"(?:^|/)(?:\.|s|gnu)?bin/[^/]+$", word)):
                    found += 1
                    if found > 40:
                        raise Unreadable("it names too many programs")
                    start([Arg(word)] + rest[k + 1:])


def told(prog, args):
    """What an interpreter is told to run: ("code", texts), ("file", [script, …]), ("module", [name, …]), ("input", []) or
    ("nothing", []). Only the options before the first plain word are its own."""
    if prog in SHELLS - {"fish"} or prog in ("source", "."):
        return told_shell(args, prog)
    letters, names, others, verbs, *glued = INTERPRETERS[prog]
    glued, k = "".join(glued), 0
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
            cluster = re.sub("K[a-zA-Z]", "K", re.match(r"\w*", text[1:]).group()) if glued else text[1:]           # ruby -Ke, perl -d:Trace
            name = next((c for c in cluster if c in letters + others + glued), "-")
            holds_code, takes_next = name in letters, name not in glued and text.find(name, 1) == len(text) - 1
        if holds_code:                       # node -pe is node -p -e
            return "code", list(option_values([Arg("-p") if a.text == "-pe" and "p" in letters else a for a in args[k:]], letters, names))
        if name == "m" and prog in PYTHONS:
            return told_module(list(option_values(args[k:k + 2], "m", "")) + args[k + 1 + takes_next:])
        k += 1 + takes_next
    if prog == "deno" and args[k:k + 1] and args[k].text == "eval":
        return "code", skip_options(args[k + 1:])[:1]
    return ("file", args[k:]) if k < len(args) and not STDIN.fullmatch(args[k].text) else ("input", [])


def told_module(given):
    """Modules of Python that run what is in their own words, or on their input."""
    name, rest = given[0].text if given else "", given[1:]
    if name == "timeit":
        return "code", [*option_values(rest, "s", "setup"), *positional(rest, "nrsu", ("number", "repeat", "setup", "unit"))]
    return ("input", []) if name in ("code", "asyncio") else ("module", given)


def script_options(prog, args):
    """options() for an interpreter such as perl or ruby, whose letters are in a table."""
    letters, _, others, _, *glued = INTERPRETERS[prog]
    args = [Arg([re.sub(r"^(-\w*?)(?:K[a-zA-Z]|(?:W|dt?):.*)", r"\1", t) for t in a.texts], a.dynamic, a.glob) for a in args]
    return options([a for a in args if a.text != "-"], letters + others, (), "".join(glued))


# bash takes its long options with one dash too.
BASH_LONG = set("""debug debugger dump-po-strings dump-strings init-file login noediting noprofile norc posix pretty-print protected rcfile restricted
verbose wordexp""".split())


def shell_options(args, prog=""):
    """The letters that a shell, or its `set`, is given as options, and the words after them. As measured with seven shells: +c does what -c
    does, zsh and ksh take a name in the same word (-oerrexit), and what comes later counts: -n +n."""
    flags, k, glued = set(), 0, prog in ("zsh", "ksh", "mksh")
    while k < len(args) and re.match(r"[-+].|-$", args[k].text):
        text = args[k].text
        k += 1
        if text in ("-", "--"):
            break
        name = text.lstrip("-")
        if text[:2] == "--" or text[0] == "-" and name in BASH_LONG and not glued:
            k += name in ("rcfile", "init-file", "emulate")
        else:
            letters, named, name = re.match("([^%s]*)(.?)(.*)" % ("o" if prog == "zsh" else "oO"), text[1:], re.S).groups()
            before = k
            if not glued:
                letters, k = letters + name, k + len(re.findall("[oO]", text))                # -eo pipefail, -O extglob
            elif named and name in ("", "c"):
                letters, k = letters + name, k + (not name and (prog == "zsh" or not re.match("[-+]", "".join(a.text for a in args[k:k + 1]))))
            name = " ".join([name] + [a.text for a in args[before:k]])
            flags = flags | set(letters) if text[0] == "-" else flags - set(letters) | {"c"} & set(letters)
        if re.search(r"exec\b", name):                     # --exec, +o noexec
            flags.discard("n")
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


def told_shell(args, prog):
    flags, words = shell_options(args, prog)
    if "n" in flags and "i" not in flags:                  # it only checks how they are written
        return "nothing", []
    told_code = any(re.fullmatch(r"[-+]\w*c\w*", a.text) for a in args[:len(args) - len(words)])           # whatever else this shell makes of it
    if "c" in flags or told_code and words and re.search(r"[\s;|&$`<>()]", words[0].text):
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


def console(run):
    """`manage.py shell -c X` does what python -c X does, and `rails console < x` what ruby < x does: those words, or None."""
    kind, words = told(run.name, run.args) if run.name in INTERPRETERS else ("file", [Arg(run.path)] + run.args)
    if kind not in ("file", "module") or not words:
        return None
    name, args = os.path.basename(words[0].text), words[1:]
    at = None if name in CONSOLES else next((k for k in first_words(args) if name + " " + args[k].text in CONSOLES), -1)
    if at == -1:
        return None
    language, takes_code, letters, names, plain = CONSOLES[name if at is None else name + " " + args[at].text]
    rest = args if at is None else args[at + 1:]
    code = next(option_values(rest, letters, names), None) or next(iter(positional(rest, letters, names.split()) if plain == "code" else []), None)
    return [Arg(language)] + ([Arg(takes_code), code] if code is not None else positional(rest, letters, names.split()) if plain == "file" else [])


def old_letters(args, wanted):
    """The values of these letters in the first word of tar, which needs no dash: tar cIf PROGRAM x.tar y. -H and -L take one on Linux only."""
    letters = args[0].text if args and re.fullmatch("[A-Za-z]+", args[0].text) else ""
    found = {id(a): a for valued in ("bCfFgIKNTVX", "bCfFgHIKLNTVX") for c, a in zip([c for c in letters if c in valued], args[1:]) if c in wanted}
    return found.values()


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
    entry = next(reversed(list(option_values(own, "", "entrypoint"))), None)               # docker takes the last one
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

    def fill(words, mark, value=unknown):
        """The words with a value where the mark is. A command line around an unknown one can still be read."""
        return [Arg([re.sub(mark, lambda _: v, t) for t in a.texts for v in value.texts],
                    a.dynamic or value.dynamic and not re.search(r"\s", a.text.strip()), a.glob) if re.search(mark, a.text) else a for a in words]

    if prog in ("find", "fd", "fdfind"):
        flags, mark = r"-[^-dteESojcxX]*[xX](?P<first>.*)|--exec(?:-batch)?(?:=(?P<named>.*))?", r"\{/{0,2}\.?\}"
        if prog == "find":
            flags, mark = r"-(?:exec|ok)(?:dir)?(?P<first>)(?P<named>)", r"\{\}"
        for n, a in enumerate(args):
            m = re.fullmatch(flags, a.text, re.S)
            if m:
                # With find a + ends the command only behind {}.
                end = next((j for j in range(n + 1, len(args)) if args[j].text == ";" or args[j].text == "+" and prog == "find" and args[j - 1].text == "{}"), len(args))
                words = [Arg(t, a.dynamic) for t in m.groups() if t] + args[n + 1:end]            # fd -Xrm
                out.append(fill(words, mark) + [unknown] * (prog != "find" and not any(re.search(mark, w.text) for w in words)))
    elif prog == "xargs":
        inner = skip_options(args, *SPECIAL["xargs"])
        own = args[:len(args) - len(inner)]
        files += option_values(own, "a", "arg-file")

        def value(letters, name=""):
            found = option_value(own, letters, name, "adEILnPsJRS", "iel")
            return found and found.text

        given = [m.group(1) or "{}" for a in own for m in [re.match(r"-[0oprtx]*i(.*)|--replace$", a.text, re.S)] if m]             # -i alone: {}
        mark = value("IJ", "replace") or "".join(given[:1])
        if value("J") and mark not in [a.text for a in inner]:
            mark = ""                                 # macOS: then -J puts the input at the end
        cut = "\0" if any(re.match(r"-[oprtx]*0|--null$", a.text) for a in own) else value("d", "delimiter")
        rows = items("\n".join(texts or ()), bool(mark), cut and unescape(cut)[:1])
        known = [Arg(w, bool(re.search("[$%s]" % HOLE, w))) for row in rows for w in row]
        in_doubt = not known or bool(files) or any(a.dynamic for a in known)
        if mark:                                  # xargs -I{} cmd {}: the input goes where the mark is
            any_of = Arg([a.text for a in known], any(a.dynamic for a in known))
            out += [fill(inner, re.escape(mark), v) for v in [any_of] * bool(known) + [unknown] * in_doubt]
            said = [n for n, v in options(own, "adEILnPsJRS", SPECIAL["xargs"][2], "iel")[0] if n in ("I", "i", "replace", "L", "l", "max-lines") or
                    n in ("n", "max-args") and v is not None and v.text != "1"]
            if inner and said[-1:] and said[-1] not in ("I", "i", "replace"):             # GNU: a later -L or -n2 takes -I back
                out.append(inner + known[:20] + [unknown] * in_doubt)
        elif inner:
            words, size = value("n", "max-args"), value("L", "max-lines") or "1" * any(re.match("-[0oprtx]*l", a.text) for a in own)
            units, size = ([1] * len(known), words) if words else ([len(row) for row in rows], size)               # -n2: two at a time; -L1: a line
            size = int(size) if re.fullmatch("[1-9][0-9]{0,5}", size or "") else len(units) or 1
            for k in range(0, len(units), size):
                out.append(inner + known[sum(units[:k]):sum(units[:k + size]) if len(out) < 20 else None])
                if len(out) > 20:
                    break
            out += [inner + [unknown]] * in_doubt
        out += [words + [unknown] for words in [misread(args, inner)] if words]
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
        lines = [t for t in re.split(r"[\n\0]", "\n".join(texts or ())) if t.strip()]
        values = values or [Arg(lines)] * (bool(lines) and not re.search(r"[\\'\"$%s]" % HOLE, "".join(lines)))
        out = [fill(words, mark, value) for value in values + [unknown] * (not values or bool(files))]
    return [words for words in out if words], files


def items(text, whole_lines, cut):
    """The items of each line that xargs reads. It takes quotes and backslashes away, and blanks part them unless whole lines count. With a
    delimiter of its own only that one parts them. It stops at a quote without an end, but by then it has started what came before."""
    if cut:
        return [[t] for t in text.split(cut) if t.strip()]
    rows, word = [[]], None
    for m in re.finditer(r"'([^'\n]*)'|\"([^\"\n]*)\"|\\(.?)|([^ \t\n'\"\\]+)|(\n)|([ \t]+)|(.)", text, re.S):
        if m.group(7):
            word = None
            break
        if m.group(5) or m.group(6) and (not whole_lines or word is None):
            rows[-1] += [] if word is None else [word]
            rows, word = rows + [[]] * bool(m.group(5)), None
        elif m.group() != "\\":
            word = (word or "") + "".join(g for g in m.groups() if g)
    return [row for row in rows + [[word]] * (word is not None) if row]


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


def taken_out(args, every):
    """The variables that `env -u NAME` or `env -i` takes out of the environment."""
    own = args[:len(args) - len(skip_options(args, "uCaPS", 0, {"unset", "chdir", "argv0", "split-string"}))]
    opts, words = options(own + args[len(own):][:1], "uCaPS", ("unset", "chdir", "argv0", "split-string"))
    names = {n for n, _ in opts}
    return list(every) if names & {"i", "ignore-environment"} or [w.text for w in words[:1]] == ["-"] else [
        t for n, v in opts if n in ("u", "unset") and v is not None for t in v.texts]


def split_string(args):
    """The text of env's -S, and the words after it, which belong to the command as they are; (None, []) without it."""
    k = 0
    while k < len(args) and args[k].text[:1] == "-" and args[k].text not in ("-", "--"):
        whole = re.match(r"-[iv0]*S|--split-string(?:=|$)", args[k].text)
        glued = whole and Arg([t[whole.end():] for t in args[k].texts], args[k].dynamic)
        if glued:
            return (glued, args[k + 1:]) if glued.text or args[k].text.endswith("=") else (args[k + 1], args[k + 2:]) if k + 1 < len(args) else (None,
                    [])
        k += 1 + takes_next(args[k].text, "uCaP", {"unset", "chdir", "argv0"})
    return None, []


def in_words(text):
    """The words that env makes of such a text, quoted for the shell. It only knows ${NAME}, and # or \\c ends the text."""
    out, word, quote, k = [], [], "", 0
    while k < len(text):
        c, two = text[k], text[k:k + 2]
        k += 1
        if c in "'\"" and quote in ("", c):
            word, quote = word or [""], c if not quote else ""
        elif not quote and (c in " \t\n\v\f\r" or two == "\\_"):
            k += two == "\\_"
            out.extend([word] if word else [])
            word = []
        elif not quote and not word and c == "#" or quote != "'" and two == "\\c":
            break
        elif c == "$" and quote != "'" and re.match(r"\{\w+\}", text[k:k + 200]):
            end = text.index("}", k) + 1
            word.append("'\"%s\"'" % text[k - 1:end])
            k = end
        else:
            if c == "\\" and two != "\\" and (quote != "'" or two[1] in "'\\"):
                c = {"_": " ", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}.get(two[1], two[1])
                k += 1
            word.append("'\\''" if c == "'" else c)
    return ["'%s'" % "".join(w) for w in out + [word] if w]


# One-liners that start what they read: awk '{system($0)}', perl -ne 'system $_'.
STARTS_LINES = {"awk": Pattern(r"\bsystem\s*\(\s*\$\w+\s*\)|\bprint(?:\s+\$\w+)?\s*\|\s*\"(?:/[^\s\"]*/)?(?:ba|da|z|k|a)?sh\b"),
                "perl": Pattern(r"\b(?:system|exec)\b\s*\(?\s*\$_(?!\w)|`\$_`|\bqx\W\$_(?!\w)"),
                "ruby": Pattern(r"\b(?:system|exec|spawn)\b\s*\(?\s*\$_(?!\w)|`#\{?\$_")}


def sed_script(args):
    """The texts of a sed script, the files that hold more of it, and those that it goes over."""
    args = [b for a, b in zip([Arg("")] + args, args) if not re.fullmatch(r"-[a-zA-Z]*i", a.text) or re.match(r"[^.]",
            b.text)]      # macOS: sed -i '' …
    opts, words = options(args, "efl", ("expression", "file", "line-length"), "i")                # -if: f is the ending of a copy
    scripts, programs = ([v for n, v in opts if n in names and v is not None] for names in (("e", "expression"), ("f", "file")))
    return (scripts, programs, words) if scripts or programs else (words[:1], [], words[1:])


def editor_commands(args):
    """The commands in the options of vi and ex: -c X, --cmd X and +X."""
    return "\n".join([t for a in option_values(args, "c", "cmd") for t in a.texts] + [t[1:] for a in args for t in a.texts if t[:1] == "+"])


def editor_starts(args, text):
    """The shell commands that this text for vi, ex or ed starts, and None when there are too many to look at. One that is handed what is in the
    editor gets the files, and what was typed in."""
    out, typed = [], []
    files = [w.text for w in positional(args, "cSsuUTwWitqp", ("cmd", "startuptime", "log", "listen", "servername")) if w.text[:1] not in ("+", "!")]
    for letter, value in effects(text):
        if letter == "a":
            typed.append(value)
        elif letter in "e?":
            out.append(value or None)
        elif letter == "i":
            held = ["cat " + shlex.quote(name) for name in files[:5]] + ["printf '%s\\n' " + shlex.quote(t) for t in typed[-5:]]
            out += ["%s | %s" % (source, value) for source in held] or [value]
    return out


# With these --exec names the program at the other end, which is this machine when the address is a folder.
GIT_ASKS = {"push", "ls-remote", "archive", "fetch-pack", "send-pack"}


def from_git(args):
    """The commands git starts for someone: bisect run, rebase -x, submodule foreach, filter-branch, difftool -x, grep -O, --upload-pack."""
    short, skip, long = SPECIAL["git"]
    args = skip_options(args, short, skip, long)
    verb, names = args[0].text if args else "", [a.text for a in args]
    follows = {"bisect": "run", "submodule": "foreach"}.get(verb)
    if follows in names:
        yield skip_options(args[names.index(follows) + 1:])
    short, long = {"rebase": ("x", "exec"), "difftool": ("x", "extcmd"), "grep": ("O", "open-files-in-pager"), "clone": ("u", ""),
                   "filter-branch": ("", "setup subdirectory-filter env-filter tree-filter index-filter parent-filter msg-filter commit-filter "
                                         "tag-name-filter")}.get(verb, ("", "exec" if verb in GIT_ASKS else ""))
    for value in option_values(args, short, long + " upload-pack receive-pack"):
        yield [value]


def option_values(args, short, long):
    """Every value of these options; `short` holds letters, `long` names."""
    names = long.split()
    for k, a in enumerate(args):
        t = a.text
        if t == "--":
            return
        name, eq, _ = t[2 * t.startswith("--"):].partition("=")
        if name in names and t[:1] == "-":                      # `long` holds names, and those of go and exiftool with their dash: -exec
            if eq:
                yield Arg([x.split("=", 1)[1] for x in a.texts if "=" in x], a.dynamic, a.glob)
            elif k + 1 < len(args):
                yield args[k + 1]
        elif short and t.startswith("-") and not t.startswith("--"):
            at = next((n for n in range(1, len(t)) if t[n] in short), None)
            if at is not None and (at == 1 or t[1:at].isalnum()):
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
        k += 1 + takes_next(t, takes_value, long_values)
    return args[k + skip:]


def takes_next(text, short, long):
    """Is the word after this option its value? `short`: the letters that take one, as in programs._table(); `long`: the names."""
    if text.startswith("--"):
        return text[2:] in long
    letters, _, glued = short.partition(":")
    first = next((n for n in range(1, len(text)) if text[n] in letters + glued), 0)
    return 0 < first == len(text) - 1 and text[first] in letters


def misread(args, inner):
    """The words from the last one before `inner` that would be the program if the option before it took no value. The tables of options are
    not right for every version of a program: `tini -s rm x`."""
    own = args[:len(args) - len(inner)]
    k = next((k for k in range(len(own) - 1, 0, -1) if re.match("-[^=]*$", own[k - 1].text) and watched(own[k].text)), None)
    return args[k:] if k and not (inner and own[k].text == inner[0].text) else []


def no_dashes(args):
    """Without a -- before the subcommand, for programs that go on reading options behind it."""
    n = next((n for n, a in enumerate(args) if a.text == "--"), None)
    plain = [k for k, a in enumerate(args[:n]) if a.text[:1] != "-" and args[k - 1 if k else 0].text[:1] != "-"]
    return args if n is None or plain else args[:n] + args[n + 1:]


def whole_options(prog, args):
    """These words with every long option in full: most programs take the beginning of a name for all of it, as in `tar --to-com X`."""
    short, _, long = OWN_OPTIONS.get(prog, ("", 0, None))         # None: all of its words may be options
    names, k, out = CUT_SHORT.get(prog, []) + sorted(long or ()), 0, list(args)
    dashes = re.compile(r"--([A-Za-z][\w.-]*)" if not prog.endswith(("npm", "npx")) else r"-{1,3}([a-z][\w-]{2,})")       # npm -registry X
    while names and k < len(out) and out[k].text != "--" and (long is None or out[k].text[:1] == "-"):
        def whole(m):
            return "--" + (m.group(1) if m.group(1) in names else next((n for n in names if n.startswith(m.group(1))), m.group(1)))
        texts = [dashes.sub(whole, t, 1) if dashes.match(t) else t for t in out[k].texts]
        if texts != out[k].texts:
            out[k] = Arg(texts, out[k].dynamic, out[k].glob)
        k += 1 + (long is not None and takes_next(out[k].text, short, long))
    return out


# What `wget -e NAME=value` takes, as in a .wgetrc, where the option of that meaning has another name. Case, _ and - make no difference there.
WGETRC = {"dirprefix": "directory-prefix", "input": "input-file", "logfile": "output-file", **{n.replace("-", ""): n for n in WGET_LONG}}
FILLED_IN = re.compile(r"\{\{\s*(\w{1,128})((?::\w+)*)\s*\}\}")
GIVES = re.compile(r"(%?)(\w{1,128})(?:\[[\d-]*\])?(?:([=@])(.*))?", re.S)


def plain_options(prog, args, variable):
    """What a program is told in a language of its own, as its other options say it, and variables of its environment. `curl --variable n=x
    --expand-url 'https://{{n}}/'` is curl --url https://x/, and `wget -e post_data=x` is wget --post-data=x."""
    if prog == "wget":
        more, env = [], {}
        for value, text in [(v, t) for v in option_values(args, "e", "execute") for t in v.texts]:
            name, eq, text = text.partition("=")
            name, text = re.sub(r"[\s_-]", "", name).lower(), text.strip()
            if name.endswith("proxy") and eq:
                env[name[:-5] + "_proxy"] = Arg(text, value.dynamic)
            elif name in WGETRC and eq:
                more.append(Arg("--%s=%s" % (WGETRC[name], text), value.dynamic))
            elif name == "checkcertificate" and text.lower() in ("off", "no", "0", "false"):
                more.append(Arg("--no-check-certificate"))
        return args + more, env
    if prog != "curl" or not any(a.text.startswith("--expand-") for a in args):
        return args, {}
    known, out, k, left = {}, [], 0, MAX_COMMAND

    def fill(m):
        nonlocal left                                    # --expand-variable 'a={{a}}{{a}}' doubles a text each time
        text, change = known.get(m.group(1), ""), m.group(2)
        left -= len(text)
        return text if left > 0 and (text[:1] in ("$", HOLE) or change in ("", ":trim")) else HOLE

    while k < len(args):
        option = re.fullmatch(r"--(expand-)?([\w.-]+)", args[k].text)
        if not option or not option.group(1) and option.group(2) != "variable" or k + 1 == len(args):
            out.append(args[k])
            k += 1
            continue
        name, value, k = option.group(2), args[k + 1], k + 2
        if option.group(1):
            texts = [FILLED_IN.sub(fill, t) for t in value.texts]
            value = Arg(texts, value.dynamic or any(HOLE in t or "$" in t for t in texts if t not in value.texts), value.glob)
        files = []
        for gives in filter(None, map(GIVES.fullmatch, value.texts if name == "variable" else ())):
            # %NAME is a variable of the environment, NAME@FILE what is in a file.
            given = variable(gives.group(2)).texts if gives.group(1) else [gives.group(4)] if gives.group(3) == "=" else [HOLE]
            known[gives.group(2)] = given[0] if len(given) == 1 == len(value.texts) else HOLE
            files += ["@" + gives.group(4)] if gives.group(3) == "@" else []
        out += [Arg("--" + name), Arg(files, value.dynamic, value.glob) if files else value]
    return out, {}


def whole_verb(prog, args):
    """The same for the subcommand: npm pub, php artisan migr:fr."""
    names, words = CUT_VERBS.get(prog, "").split(), positional(args, "Cw", ("prefix", "workspace", "registry", "userconfig", "working-dir"))
    if prog == "php" and words and os.path.basename(words[0].text) == "artisan":
        names, words = CUT_VERBS["artisan"].split(), words[1:]
    if not words or not names or words[0].text in names:
        return args
    parts = words[0].text.split(":")
    whole = next((n for n in names if len(parts) == n.count(":") + 1 and all(p and x.startswith(p) for p, x in zip(parts, n.split(":")))), None)
    return [Arg(whole) if whole and a is words[0] else a for a in args]


def option_value(args, short, long="", others="", glued=""):
    """The value of the first of these options, however it is written: -x VALUE, -xVALUE, -abx VALUE, --long VALUE or --long=VALUE; else None.
    `others`: more letters that take a value. What comes after one of them in the same word is no option."""
    names = {*short, *long.split()}
    return next((v for n, v in options(args, short + others, names, glued)[0] if n in names and v is not None), None)


def options(args, takes_value="", long_values=(), glued=""):
    """Split into [(name, Arg or None)] and plain words, reading short clusters (-sSLo file). `glued`: letters whose value only stands in the
    same word, as in perl -i.bak. The next word is never theirs."""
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
                if t[j] in takes_value or t[j] in glued:
                    if j + 1 < len(t):
                        opts.append((t[j], Arg([x[j + 1:] for x in a.texts], a.dynamic, a.glob)))
                    elif t[j] in glued:
                        opts.append((t[j], None))
                    elif k < len(args):
                        opts.append((t[j], args[k]))
                        k += 1
                    break
                opts.append((t[j], None))
        else:
            words.append(a)
    return opts, words


def positional(args, takes_value="", long_values=(), glued=""):
    return options(args, takes_value, long_values, glued)[1]


def first_words(args):
    """Where the first word that is no option can stand: `npm -g config` and `npm -w web config` look the same to whoever does not know npm.
    So each word behind an option counts, up to the first that stands behind none."""
    behind = False
    for k, a in enumerate(args):
        if re.match(r"[-+].", a.text):                     # also cargo +nightly
            behind = "=" not in a.text
            continue
        yield k
        if not behind:
            return
        behind = False


def after_verb(args, verbs):
    """[(the last word of the subcommand, the words after it)] for each place where one of these can stand. `verbs`: a pattern of words_of()."""
    line = " ".join(one_word(a.text) for a in args) + " "
    at = [0] + [m.end() for m in re.finditer(" ", line)]
    for k in first_words(args):
        words = verbs.match(line, at[k])
        if words:
            words = words.group().split()
            yield words[-1], args[k + len(words):]


def one_word(text):
    """This text as one word of a line that a pattern goes over."""
    return re.sub(r"\s", "_", text) or "_"
