"""How a piece of code in Python, JavaScript, Ruby, Perl or PHP is put together, as far as inline.py needs it: its strings,
the arguments of a call, its statements, and which names hold what. One reading fits all these languages, none exactly.

Every step takes time in proportion to the length of the text, because the text may come from an attacker.
"""
from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import Counter
from functools import cached_property

from .common import Pattern
from .shell import HOLE

# A string. One with three quotes or in backticks can go over several lines. In some languages every string can, but this is only
# believed where a value begins (LONG): an apostrophe in a comment would turn everything after it inside out. A quote after a
# backslash opens nothing.
STRINGS = (r"'(?<!\\')(?:''.*?'''|[^'\\\n]*(?:\\.[^'\\\n]*)*')|\"(?<!\\\")(?:\"\".*?\"\"\"|[^\"\\\n]*(?:\\.[^\"\\\n]*)*\")"
           r"|`(?<!\\`)[^`\\]*(?:\\.[^`\\]*)*`")
LONG = r"[frbuFRBU]{0,2}(?:%s)" % STRINGS.replace(r"\n", "")
STRING = Pattern(STRINGS, re.S)
AT_STRING = Pattern(r"\s*(%s)" % LONG, re.S)
TOKEN = Pattern(r"[(\[,](?<!\\.)\s*%s|%s|[()\[\]{},;\n](?<!\\.)" % (LONG, STRINGS), re.S)
FILLED = Pattern(r"[$#]?\{[^{}]*(?:\}|$)")                                  # ${x}, #{x} and {x} in a string
ESCAPED = Pattern(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|(.))", re.S)
OBJECT = Pattern(r"(?:[=(,:\[?&|]|\breturn)\s*$")                           # what stands before the { of {"a": 1}, but not of a block
GOES_ON = Pattern(r"[ \t]*(?:\??\.\w|->|&\.)")                              # a line that begins with .then(…) belongs to the one before
_NAME = r"[A-Za-z_][\w$]*"
_BEGINS = r"(?<!\w)(?<![\w$]\$)"                          # a name does not begin anew after the $ in a$b$c, but it does in $a
WORD = Pattern(r"(?:(?<!\.)%s|(?<=\.\.\.))%s(?![\w$])(?!\s*=(?![=>]))" % (_BEGINS, _NAME))
# What gives names a value: x = …, {x, y} = …, for x in … stand before the value, … as x, … => x and |x| after it.
SETS = Pattern(r"(?<!\.)%s(%s)(?:\s*:(?:[^=;,(){}\n]{1,60}+|[^=;(){}\n]{1,60}[\]>]\s*+))?\s*(?:[-+*/|&.:]|\|\||\?\?|<<)?=(?![=>~])"
                  r"|[\[{(]([\w\s,$:.]{1,300})[\]})]\s*=(?![=>~])"
                  r"|\bfor(?:each)?\b(?:([\w\s,$()\[\]{}@%%]{1,200}?)\s(?:in|of)\s|[\s\w]{1,20}\$(\w+)\s*\()"
                  r"|(?<![^\n;{])[ \t]*(\w+(?:[ \t]*,[ \t]*\*?\w+){1,20})[ \t]*:?=(?![=>~])" % (_BEGINS, _NAME))
TAKES = Pattern(r"\(([\w\s,$\[\]{}:=.]{1,200})\)\s*=>|(?<![\w$.])(%s)\s*=>|\bfunction\b[\s\w*]{0,80}\(([\w\s,$]{1,200})\)|\|([\w\s,()]{1,80})\|"
                   r"|\blambda\b([\w\s,*]{1,80}):|\bas\s+(\$?%s(?:\s*=>\s*\$%s)?)" % (_NAME, _NAME, _NAME))
# …and what hands it each element of a list: ["a", "b"].forEach(x => …), %w[a b].each { |x| … }, foreach ($list as $x).
EACH = Pattern(r"\.(?:forEach|flatMap|map|each)\s*(?:\(\s*(?:async\s*)?(?:(?:function\s*)?\(\s*)?|(?:\{|do)\s*\|\s*)(%s)"
                  r"|(?<!\s)\s+as\s+(?:\$\w+\s*=>\s*)?\$(\w+)" % _NAME)
# What adds to such a value later: cmd += x, cmd.extend(x), and for one element cmd.append(x), cmd << x, push @cmd, x.
ADDS = Pattern(r"(?<![\w.$@])[$@]?(%s)\s*(?:(?:\+|\.)=|\.(?:extend|concat)\s*\(|(<<=?|\[\s*\]\s*=(?!=)|\.(?:append|push)\s*\())"
                  r"|\bpush\s*\(?\s*@(%s)(\s*,)" % (_NAME, _NAME))
# The list behind `for a, b in`: what counts its elements, what takes them from several lists, and what gives the names in it as well.
IN_ROWS = Pattern(r"\s*(?:(enumerate)\s*\(|(zip)\s*\(|(?:Object\.entries\s*\(\s*)?(?:[$@]?(\w+)|(?=[\[({])))")
PAIR = Pattern(r"[^:=]{1,300}?(?::(?!:)|=>)")
KEYWORDS = {"const", "let", "var", "my", "await", "async"}
# `cfg.url` and `cfg["url"]` are a part of cfg; `r.text` and `data.strip()` are still all of it.
PART = Pattern(r"\s*(?:(?:\??\.|->)(?!\w+\s*\(|(?:text|content|stdout|stderr|output|body)\b)[\w{]|\??\.get\s*\(|(?:\?\.)?\[)")
# The argument of a call: a list, an option or a function; what joins two strings, and what leaves a string as it is.
LISTED = Pattern(r"\s*(?:(?:new\s+)?(?:\w+\s*)?\[\s*\]\s*(?:\w+\s*)?)?\{(?=\s*(?:\"[^\"\n]*\"|'[^'\n]*')\s*[,}])"                  # Go, Java, Lua: []string{"a", "b"}
                 r"|\s*(?:(?:List|Set)\.of|Arrays\.asList|\w*[lL]istOf|arrayOf|Seq|List|Array)\s*\("
                 r"|\s*(?:\*|\.{3})?(?:%w)?[\[(]|\{[^{}()\[\]]*\b(?:args|cmd|command)\s*(?::\s*\[|=\s*\{)")
NAMED = Pattern(r"\s*(?:(?:args|cmd|command|path|name|file|dst|mode)\s*=(?!=)|(?:(?:at|to)(?:Path|File)?|fileURLWithPath)\s*:)\s*")
NO_VALUE = Pattern(r"\{|\w+\s*(?:=(?!=)|:(?!:))|(?:async\s*)?(?:\w+|\([^()]{0,200}\))\s*=>|(?:function|lambda)\b")
PLUS = Pattern(r"\+|(?<!&)&(?!&)|(?<!\.)\.\.(?!\.)|<>|(?<!\.)\.(?=\s*[$'\"])|(?<=\s)\.(?=\s)|\.concat(?=\s*\()")
SAME = Pattern(r"(?:split|r?strip|trim|encode|decode|toString|shellsplit|chomp|freeze)\b")
JOIN = Pattern(r"\.join\s*\(")
INSIDE, AT_END = Pattern(r"\s*[({\[]"), Pattern(r"\s*\Z")
DOTTED = Pattern(r"%?[\w.]*\Z")                                             # a.b, and the %w before a bracket
PLACES = Pattern(r"\{[^{}]*\}|%[\w.]+")
# What else gives a name a value: an import, and the brackets after `def x` or before a {, but not those of an `if`.
ALSO = Pattern(r"\b(?:def|import)\b[^\n;]{1,300}")
DEFINES = Pattern(r"\b(?:def|function|func|fun|fn|sub)\b[\w\s$*.]{0,60}\Z")
BLOCK = Pattern(r"\)\s*(?::[^(){};\n]{1,100})?(?:\{|=>)")
ASKING = Pattern(r"\b(?:if|elsif|unless|while|until|for|foreach|switch)\s*\Z")
# A function that this code defines, up to the bracket with its parameters: def f(x), function f(x), f = (x) =>. Those of f = x =>,
# f = lambda x: and sub f { my ($x) = @_; are in the text that this finds. And the call of a function.
FUNCTION = Pattern(r"\b(?:def|function|func|fun|fn)\s+(%(name)s)\s*\("
                      r"|%(begins)s(%(name)s)\s*=\s*(?:async\s*)?(?:function\s*)?\((?=[^()\n]{0,200}\)\s*(?::[^(){};\n]{1,100})?(?:=>|\{))"
                      r"|%(begins)s(%(name)s)\s*=\s*(?:(?:async\s+)?(%(name)s)\s*=>|lambda\s+([^:\n]{1,200}):)"
                      r"|\bsub\s+(%(name)s)\s*\{\s*my\s*(?:\(([^()]{1,200})\)\s*=\s*@_|(\$\w+)\s*=\s*shift\b)" % {"name": _NAME, "begins": _BEGINS})
CALL = Pattern(r"%s(%s)\(" % (_BEGINS, _NAME))
EITHER = Pattern(r"\b(?:if|else|unless|or|and)\b|\|\||&&|\?\??(?!\.)|:|=>")    # what stands between two values of which only one counts
# What gives back the text that it is given, or the address: URI(x), new URL("/x", base), urljoin(base, "/x").
TEXTS = Pattern(r"(?:str|String|(?:textwrap\.)?dedent|(?:shlex\.)?quote|URI(?:\.parse|\.join)?"
                   r"|(?:new\s+)?(?:[\w.]{1,40}\.)?(?:URL|urljoin|Request))\s*\(")
# What puts a path together: join("a", "b"), and in Python Path("a") / "b", or "a" + "/b".
PATHS = Pattern(r"(?<![\w.])(?:(?:(?:os\.path|posixpath|path|File)\.|File::Spec->)(?:join|resolve|expanduser|expand_path|abspath|realpath|normpath"
                   r"|normalize|catfile)|(?:pathlib\.)?(?:Pure)?(?:Posix)?Path|Pathname\.new|catfile|join|implode|expanduser"
                   r"|filepath\.Join|Path\.of|Paths\.get|(?:new\s+)?File|URL(?=\(fileURLWithPath))\s*\(")
_PIECE = r"\s*[frbu]{0,2}(?:'[^'\n\\]{0,200}'|\"[^\"\n\\]{0,200}\")"
DIVIDED = Pattern(r"(?:/|\+(?=\s*[frbu]{0,2}['\"]/))%s(?:\s*[/+]%s)*" % (_PIECE, _PIECE))
FOLDER = Pattern(r"(?:\bPath\([^()]*\)|\b[\w.]+(?:\(\))?|[)\]]|(['\"])[^'\"\n]*\1)\s*\Z")       # what stands before the first of these
PLACED = Pattern(r"(%s)|(?<=[\w)\]'\"])(\s*/\s*)(?=[frbu]{0,2}['\"])|[$@]?%s" % (STRINGS, WORD.pattern), re.S)
SHORT = Pattern(r"[^'\"`\\\n{}$%s]{1,120}" % HOLE)
MOST = 2000                                                                    # characters of an argument in which names are filled in
MANY = 5000                                                                    # places that a name is followed to
ENOUGH = 300_000                                                               # work that goes into code, about one for each character that is read
KNOWN = {"sys.executable": "python3", "process.execPath": "node", "process.argv[0]": "node", "RbConfig.ruby": "ruby"}
KNOWN |= dict.fromkeys(("Path.home()", "pathlib.Path.home()", "os.homedir()", "homedir()", "Dir.home", "os.environ['HOME']", "os.environ.get('HOME')",
                        "os.getenv('HOME')", "process.env.HOME", "vim.env.HOME", "process.env['HOME']", "ENV['HOME']", "ENV.fetch('HOME')", "getenv('HOME')",
                        "os.Getenv('HOME')", "os.UserHomeDir()", "System.getenv('HOME')", "System.getProperty('user.home')", "NSHomeDirectory()",
                        "System.get_env('HOME')", "System.user_home!()", "expand('~')", "expand('$HOME')", "vim.fn.expand('~')", "vim.fn.expand('$HOME')"), "~")
KNOWN |= dict.fromkeys(("os.getcwd()", "process.cwd()", "Path.cwd()", "pathlib.Path.cwd()", "Dir.pwd"), ".")


def string_at(text, start=0):
    """The string that begins here, with … where the code puts something in, and where it ends; (None, start) when there is none."""
    m = AT_STRING.match(text, start)
    if not m:
        return None, start
    kind, quoted = re.match(r"(\w*)(.*)", m.group(1), re.S).groups()
    n = 3 if len(quoted) > 5 and quoted[:3] in ("'''", '"""') else 1
    inside = quoted[n:-n]
    if "f" in kind.lower() or quoted[0] == "`" or "#{" in inside:
        inside = FILLED.sub(filled, FILLED.sub(filled, inside))
    return inside if "r" in kind.lower() else ESCAPED.sub(unescaped, inside), m.end()


def filled(m):
    return known(m.group(0).strip("$#{ }"))


def known(expression):
    """What an expression stands for: itself when it is a string, a program, the home folder, the current one, or …"""
    value, end = string_at(expression)
    return value if value is not None and end == len(expression) else KNOWN.get(expression.strip().replace('"', "'"), HOLE)


def unescaped(m):
    if m.group(3) is None:
        return chr(int(m.group(1) or m.group(2), 16))
    return {"n": "\n", "t": "\t", "\n": ""}.get(m.group(3), m.group(3) if m.group(3) in "\\'\"`$#" else m.group(0))


def arguments(text, start, bracket=True):
    """Where each argument of a call begins and ends. `start` is just after the opening bracket; without a bracket they go on
    to the end of the line or the statement."""
    depth, begin, parts = 0, start, []
    first = AT_STRING.match(text, start)
    for m in TOKEN.finditer(text, first.end() if first else start):
        t = m.group(0)
        if t[0] in "([{":
            depth += 1
        elif t[0] in ")]}":
            depth -= 1
            if depth < 0:
                return parts + [(begin, m.start())]
        elif depth:
            continue
        elif t[0] == "," or bracket and t == ";":              # Julia: rm("x"; recursive=true)
            parts.append((begin, m.start()))
            begin = m.start() + 1
        elif not bracket and (t == ";" or "\n" in t):
            return parts + [(begin, text.index("\n", m.start()) if "\n" in t else m.start())]
    return parts + [(begin, len(text))]


def split(pattern, text, begin, end):
    """The parts of this text between what the pattern finds there, outside of strings and brackets."""
    first = AT_STRING.match(text, begin, end)
    edges = [begin, first.end() if first else begin]           # where each string and each bracket begins and ends
    depth = 0
    for m in TOKEN.finditer(text, edges[1], end):
        t = m.group(0)[0]
        if t in "([{":
            edges += [m.start()] * (depth == 0)
            depth += 1
        elif t in ")]}":
            depth -= 1
            edges += [m.end()] * (depth == 0)
        elif depth == 0 and t not in ",;\n":
            edges += m.span()
    cuts = [at for m in pattern.finditer(text, begin, end) if bisect_right(edges, m.start()) % 2 == 0 for at in m.span()]
    cuts = [begin] + cuts + [end]
    return list(zip(cuts[::2], cuts[1::2]))


def values(given, depth=0, nth=0):
    """The strings of an argument, with … for what is only known when it runs: one for "x", several for ["x", y] and {args: ["x", y]},
    none for an option or a function. Of alternatives, as in `x or "y"`, the nth one of which something is known."""
    named = NAMED.match(given)
    given = given[named.end() if named else 0:].strip()
    if not given or NO_VALUE.match(given) and not (given[0] == "{" and LISTED.match(given)):
        return []
    either = split(EITHER, given, 0, len(given)) if EITHER.search(given) else ()
    if len(either) > 1:
        choices = [found for part in either for found in [values(given[slice(*part)], depth, nth)] if "".join(found).strip(HOLE + " ")]
        choices = [found for i, found in enumerate(choices) if found not in choices[:i]]
        return choices[min(nth, len(choices) - 1)] if choices else [HOLE]
    found, goes_on = [], False
    for begin, end in split(PLUS, given, 0, len(given)):
        more, several = summand(given[begin:end], depth, nth)
        if goes_on and given.endswith(".concat", 0, begin):    # "a".concat(x, "b")
            more, several = ["".join(more)], False
        if goes_on and more and not several:                   # "a" + x is one string, ["a"] + x are two
            more[0] = found.pop() + more[0]
        found += more
        goes_on = bool(found) and not several
    return found


def summand(given, depth, nth):
    """The strings of one part of a sum, and whether it is a list."""
    listed = LISTED.match(given) if depth < 3 else None
    if listed:
        parts = arguments(given, listed.end())
        words = given[listed.end():parts[-1][1]].split() if "%" in listed.group(0) else [
            x for a, b in parts for x in values(given[a:b], depth + 1, nth)]
        joined = JOIN.match(given, parts[-1][1] + 1)
        if joined:                                             # ["a", "b"].join(" && ")
            between = string_at(given, joined.end())[0]
            return [(" " if between is None else between).join(words)], False
        return words, len(parts) > 1 or listed.group(0).strip() != "("
    value, stop = string_at(given)
    if value is None:
        return [put_together(given.strip(), depth, nth)], False
    more = ""
    while more is not None:                                    # "a" "b"
        value += more
        more, stop = string_at(given, stop)
    rest = given[stop:].strip()
    joined = JOIN.match(rest)
    if joined:                                                 # " && ".join(["a", "b"])
        return [value.join(values(rest[slice(*arguments(rest, joined.end())[0])], depth + 1, nth))], False
    if rest.startswith(("%", ".format")):                      # "%s -rf" % "rm"
        filling = iter(values(rest.removeprefix(".format").lstrip("%"), depth + 1, nth))
        return [PLACES.sub(lambda m: next(filling, HOLE), value)], False
    return [value + (" " + HOLE) * (rest[:1] in (".", "[") and not SAME.match(rest, 1))], False      # "a b".split() is what it looks like


def put_together(given, depth, nth):
    """The path that os.path.join("a", x) or Path("a") makes, the text of join(" ", "a", "b"), or what else is known of what is no string."""
    call = (PATHS.match(given) or TEXTS.match(given)) if depth < 4 else None
    parts = arguments(given, call.end()) if call else []
    if not call or given[parts[-1][1] + 1:] not in ("", ".expanduser()", ".resolve()", ".absolute()"):
        return known(given) if given else ""
    words = [x for a, b in parts for x in values(given[a:b], depth + 1, nth)]
    if words and not re.search(r"[\w.~/%s]" % HOLE, words[0]):
        return words[0].join(words[1:])
    if re.match(r"new\s+(?:\w+\.)?URL", given):                 # the address that "/x" belongs to comes second
        words = words[1:2] + words[:1]
    path, resets = "", re.match(r"os\.|p\w{1,40}\.resolve|\w{0,40}\.?\w{0,40}Path", given)             # there a part that begins with / starts anew
    for word in words:
        anew = not path or "://" in word or resets and word[:1] in ("/", "~")
        path = word if anew else path.rstrip("/") + "/" + word.lstrip("/")
    return path or HOLE


class Flow:
    """Which names hold what: it follows `c = get(url).text; d = c`, `for line in get(url)`, `with get(url) as c` and
    `get(url).then(c => …)`. It does not ask which function a name belongs to."""

    def __init__(self, text):
        self.text, self.read, self.work = text, {}, 0
        # Where the statements end: at each ; and line break outside of (…), […] and {"a": 1}.
        self.ends = []
        # At each bracket, the one that is open after it. For each that is closed where that is, and where the commas in it are.
        self.brackets, self.inside, self.closed, self.commas = [], [], {}, {}
        pending = []
        for m in TOKEN.finditer(text):
            t, at = m.group(0)[0], m.start()
            if t in "([{":
                pending.append((at, t != "{" or bool(OBJECT.search(text, max(0, at - 9), at))))
            elif t in ")]}":
                if pending:
                    self.closed[pending.pop()[0]] = at
            else:
                if t == "," and pending:
                    self.commas.setdefault(pending[-1][0], []).append(at)
                elif t in ";\n" and not (pending and pending[-1][1]) and not GOES_ON.match(text, m.end()):
                    self.ends.append(at)
                continue
            self.brackets.append(at)
            self.inside.append(pending[-1][0] if pending else None)

    def statement(self, at):
        """The number of the statement at this place."""
        return bisect_left(self.ends, at)

    def opening(self, at):
        """Where the bracket around this place is opened; None when there is none."""
        i = bisect_left(self.brackets, at) - 1
        return self.inside[i] if i >= 0 else None

    def end_of(self, at):
        """Where the brackets around this place are closed, or else its statement ends."""
        number = self.statement(at)
        end = self.ends[number] if number < len(self.ends) else len(self.text)
        return min(end, self.closed.get(self.opening(at), end))

    @cached_property
    def opened(self):
        """At each closing bracket, where it is opened."""
        return {end: begin for begin, end in self.closed.items()}

    def before(self, at):
        """Where the expression begins that ends here: x.y, ["x", "y"], (x / y) and Path("x")."""
        begin = self.opened.get(at - 1, at)
        return DOTTED.search(self.text, max(0, begin - 80), begin).start()

    @cached_property
    def words(self):
        """Each name with the places where its value is used."""
        found = {}
        for m in WORD.finditer(self.text):
            found.setdefault(m.group(0), []).append(m.start())
        return found

    @cached_property
    def sets(self):
        return list(SETS.finditer(self.text))

    @cached_property
    def gives(self):
        """The places that give names a value: (place, names, those that get all of it), first those that stand before the value,
        then those after it. {a, ...b} = x gives a only a part of it."""
        found = [], []
        for matches, gives in zip((self.sets, TAKES.finditer(self.text)), found):
            for m in matches:
                names = {n for g in m.groups() if g for n in re.findall(_NAME, g)} - KEYWORDS
                gives.append((m.start(), names, set(re.findall(r"\.\.\.(\w+)", m.group(0))) if m.group(0)[0] == "{" else names))
        return found

    @cached_property
    def assigned(self):
        """Each name with the values that it gets, (begin, end, one after the other): `cmd = […]`, `for cmd in (…)`, but not `cmd += …`
        and f(cmd=…)."""
        found, self.told = {}, Counter()
        for m in self.sets:
            one, listed, looped, perl, _ = m.groups()
            names = [name for name in re.findall(_NAME, next(filter(None, m.groups()))) if name not in KEYWORDS]
            opening = self.opening(m.start()) if one else None
            if (m.group(0).endswith(("+=", ".=")) or listed and (len(names) < 2 or m.group(0)[0] == "{")
                    or opening is not None and self.text[opening] == "("):
                continue
            begin, end = (m.end() - 1, self.end_of(m.end()) + 1) if perl else (m.end(), self.end_of(m.end()))         # for $x (…)
            each = bool(looped or perl)
            if len(names) == 1:
                values = [[(begin, end, each)]]
            else:
                values = self.rows(begin, end, found) if each else self.several(begin, end, bool(listed))
                if not re.search(r"\*|\.{3}", m.group(0)):       # [a, b] = [1, 2, 3] leaves the last one out
                    values = values[:len(names)]
                if len(values) == 1 and m.group(0).endswith(":="):                            # x, err := f()
                    names = names[:1]
            for name, given in zip(names, values) if len(names) == len(values) else ():
                if given:
                    found.setdefault(name, []).extend(given)
                    self.told[name] += 1
        for m in EACH.finditer(self.text):
            name = m.group(1) or m.group(2)
            found.setdefault(name, []).append((self.before(m.start()), m.start(), True))
            self.told[name] += 1
        return {name: sorted(given) for name, given in found.items()}

    def several(self, begin, end, listed):
        """What each of the names gets in a, b = "x", "y", and when they are `listed` too, as in [a, b] = ["x", "y"]."""
        inside = INSIDE.match(self.text, begin, end)
        if inside and AT_END.match(self.text, self.closed.get(inside.end() - 1, begin) + 1, end):
            return [[(*part, False)] for part in self.parts(inside.end() - 1)]
        return [] if listed else [[(*part, False)] for part in arguments(self.text, begin, False)]

    def rows(self, begin, end, found):
        """What each of the names gets after `for a, b in`: of [("x", "y"), ("u", "v")] the first "x" and "u"."""
        text, listed = self.text, IN_ROWS.match(self.text, begin, end)
        if not listed:
            return []
        if listed.group(1) or listed.group(2):
            given = [[(*part, True)] for part in self.parts(listed.end() - 1)]
            return [[]] + given[:1] if listed.group(1) else given
        held = found.get(listed.group(3), ())                      # a name that holds the list
        inside = INSIDE.match(text, *(held[-1][:2] if held else (listed.end(), end)))
        opening = inside.end() - 1 if inside else -1
        lines = []
        for begin, end in self.parts(opening) if self.work < ENOUGH else ():        # beyond that Inline asks about the code
            self.work += 30 + end - begin
            pair = PAIR.match(text, begin, end) if text[opening] == "{" else None
            inner = INSIDE.match(text, begin, end)
            lines.append([(begin, pair.end() - 1), (pair.end(), end)] if pair else self.parts(inner.end() - 1) if inner else [])
        return [[(*line[n], False) for line in lines if len(line) > n] for n in range(max(map(len, lines), default=0))]

    @cached_property
    def known(self):
        """The names that stand for nothing but what `assigned` tells. A parameter may be anything."""
        text, last = self.text, 0
        others = [m.group(0) for m in ALSO.finditer(text)]
        for begin, end in sorted(self.closed.items()):
            if begin < last or text[begin] != "(":
                continue
            before = max(0, begin - 80), begin
            if DEFINES.search(text, *before) or BLOCK.match(text, end) and not ASKING.search(text, *before):
                others.append(text[begin:end])
                last = end
        others = set(re.findall(_NAME, " ".join(others)))
        times = Counter(name for gives in self.gives for _, names, _ in gives for name in names)
        return {name for name in self.assigned if name not in others and times[name] == self.told[name]}

    def parts(self, at):
        """The arguments in the bracket that is opened here."""
        edges = [at, *self.commas.get(at, ()), self.closed[at]] if at in self.closed else []
        return [(a + 1, b) for a, b in zip(edges, edges[1:])]

    @cached_property
    def functions(self):
        """The parameters of the functions that this code defines, each with (where that is, name of the function, number)."""
        found = {}
        for m in FUNCTION.finditer(self.text):
            function, *inside = filter(None, m.groups())
            given = inside[0].split(",") if inside else [self.text[slice(*part)] for part in self.parts(m.end() - 1)]
            names = [(re.findall(_NAME, parameter) or [""])[0] for parameter in given]
            for n, name in enumerate(names[1:] if names[:1] in (["self"], ["cls"]) else names):
                found.setdefault(name, []).append((m.start(), function, n))
        return found

    @cached_property
    def calls(self):
        """The arguments of each call of these functions."""
        names, found = {function for given in self.functions.values() for _, function, _ in given}, {}
        for m in CALL.finditer(self.text) if names else ():
            if m.group(1) in names:
                found.setdefault(m.group(1), []).append(self.parts(m.end() - 1))
        return found

    def handed(self, name, at):
        """What the calls of the function around this place give to its parameter `name`."""
        given = self.functions.get(name, ())
        i = bisect_left(given, (at,)) - 1
        _, function, n = given[i] if i >= 0 else (0, "", 0)
        return [(*parts[n], False) for parts in self.calls.get(function, ()) if n < len(parts)]

    @cached_property
    def added(self):
        """What is added to a value before its name gets another one, by where this value begins: (begin, end, is it one element)."""
        found = {}
        for m in ADDS.finditer(self.text):
            given = self.assigned.get(m.group(1) or m.group(3), ())
            i, begin, end = bisect_left(given, (m.start(),)) - 1, m.end(), self.end_of(m.end())
            one = bool(m.group(2) or m.group(4))
            parts = arguments(self.text[begin:end], 0) if one and end - begin < MOST else [(0, end - begin)]
            if i >= 0:
                found.setdefault(given[i][0], []).extend((begin + a, begin + b, one) for a, b in parts)
        return found

    @cached_property
    def fixed(self):
        """What to read in the place of the names that only ever stand for one short text or list: "x", os.path.join("x", "y"), ["x", y]."""
        found = {}
        for name, ((begin, end, each), *more) in self.assigned.items():
            if name in self.known and not more and not each and end - begin < 300:
                given = self.placed(begin, end, found).strip()
                value = values(given)
                rest = PATHS.sub("(", STRING.sub("", given))
                if len(value) == 1 and SHORT.fullmatch(value[0]) and (given in KNOWN or re.fullmatch(r"[\s+]*(?:\([\s+(),]*)?", rest)):
                    found[name] = "'%s'" % value[0]
                elif value and given[0] != "{" and LISTED.match(given):
                    found[name] = given
        return found

    def placed(self, begin, end, fixed):
        """This argument, with these texts in the place of the names that hold them, and Path("a") / "b" as a sum."""
        def inside(m):
            text = fixed.get(m.group(0).strip("$#{ }"), "")
            return text[1:-1] if text[:1] == "'" else m.group(0)

        def put(m):
            if m.group(1):
                return FILLED.sub(inside, m.group(1))
            return "+'/'+" if m.group(2) else fixed.get(m.group(0).lstrip("$@"), m.group(0))

        given = PLACED.sub(put, self.text[begin:end]) if end - begin < MOST else self.text[begin:end]
        return given + "".join(("+[%s]" if one else "+%s") % self.text[a:b] for a, b, one in self.added.get(begin, ()))

    def values(self, begin, end, nth=0):
        """values() of this argument, with what its names stand for: a + "/x", f"{a}/x"."""
        if (begin, end, nth) not in self.read:
            self.read[begin, end, nth] = values(self.placed(begin, end, self.fixed), nth=nth)
        return self.read[begin, end, nth]

    def paths(self):
        """Where the code puts a path together, each with where that ends."""
        for m in PATHS.finditer(self.text):
            if m.end() - 1 in self.closed:                     # not in a string
                yield m.start(), self.closed[m.end() - 1] + 1
        for m in DIVIDED.finditer(self.text):
            yield (FOLDER.search(self.text, max(0, m.start() - 80), m.start()) or m).start(), m.end()

    @cached_property
    def given(self):
        """What gives names a value by the number of the statement, each with whether the value stands before the names."""
        found = {}
        for after, gives in enumerate(self.gives):
            for at, names, all_of_it in gives:
                found.setdefault(self.statement(at), []).append((at, names, all_of_it, after))
        return dict(sorted(found.items()))

    def uses(self, source, names=(), whole=False):
        """The places where the code uses what `source` finds, or a name that holds it. `whole`: `cfg.url` does not use cfg."""
        used, spans, held = [], {}, set()

        def use(at):
            used.append(at)
            number = self.statement(at)
            first, last = spans.get(number, (at, at))
            spans[number] = min(first, at), max(last, at)

        def hold(name):
            held.add(name)
            for at in self.words.get(name, ()):
                if not (whole and PART.match(self.text, at + len(name))):
                    use(at)

        for m in source.finditer(self.text):
            use(m.start())
        for name in names:
            hold(name)
        for _ in range(3 if used else 0):
            for number, gives in self.given.items():
                if number not in spans:
                    continue
                for at, names, all_of_it, after in gives:
                    first, last = spans[number]
                    if at > first if after else at < last:
                        for name in (all_of_it if whole else names) - held:
                            hold(name)
        return sorted(used)

    def trace(self, marks, stops):
        """These marks, (place, label), and each use of a name that was given such a value: BASE in `BASE = "https://…"; get(BASE)`.
        A call that `stops` finds in between gives back something else. Not all of them are found when there are more than MANY."""
        found, seen, sets = list(marks), set(), self.gives[0]
        stops = [m.start() for m in stops.finditer(self.text)]
        for at, label in found:                                # it grows on the way
            if len(found) > MANY:
                break
            begin = at
            for _ in range(5):                                 # c = Client(headers={"x": key}) gives it to headers and to c
                i = bisect_left(sets, (begin,)) - 1
                if i < 0 or self.statement(sets[i][0]) != self.statement(at) or within(stops, sets[i][0], at):
                    break
                for name in sets[i][1]:
                    if (name, label) not in seen:
                        seen.add((name, label))
                        found += [(p, label) for p in self.words.get(name, ())]
                begin = self.opening(sets[i][0])
                if begin is None or self.text[begin] != "(" or self.closed.get(begin, at) <= at:
                    break
        return found


def within(places, begin, end):
    """Is one of these places, which are sorted, in this part of the text?"""
    i = bisect_left(places, begin)
    return i < len(places) and places[i] < end
