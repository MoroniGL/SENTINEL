"""What `make` and `npm run` do: the command lines in the files that describe a project's tasks."""
from __future__ import annotations

import fnmatch
import itertools
import json
import re
import shlex

from .common import Pattern
from .programs import SHELLS, program
from .shell import HOLE, MAX_CHOICES, Unreadable

MAKEFILES = ("GNUmakefile", "makefile", "Makefile")
# Where these programs look for their tasks.
TASK_FILES = {**dict.fromkeys(("make", "gmake"), MAKEFILES), "composer": ("composer.json",), "deno": ("deno.json", "deno.jsonc", "package.json"),
              **dict.fromkeys(("npm", "pnpm", "yarn", "bun", "run-s", "run-p", "npm-run-all", "concurrently", "turbo", "lerna"), ("package.json",))}
_INSTALL = "preinstall install postinstall prepublish prepare pre-*-cmd post-*-cmd *-autoload-dump"
# Scripts that run without being named.
ALSO_RUNS = {**dict.fromkeys("install i ci add update up upgrade require link rebuild rb".split(), _INSTALL),
             **dict.fromkeys("it cit install-test install-ci-test".split(), _INSTALL + " test"), "t": "test", "tst": "test", "restart": "stop start",
             "pack": "prepack prepare postpack", "publish": "prepublishOnly prepack prepare postpack publish postpublish",
             "version": "preversion version postversion"}
# Variables that make sets by itself.
BUILT_IN = {"MAKE": "make", "CC": "cc", "CXX": "g++", "AR": "ar", "LD": "ld", "RM": "rm -f", "CURDIR": ".", "SHELL": "/bin/sh"}
# How many arguments a function of make has. In all others a comma is part of the only one.
ARGUMENTS = {"if": 3, "foreach": 3, "subst": 3, "patsubst": 3, "addprefix": 2, "addsuffix": 2, "or": 99, "and": 99, "call": 99}
CONDITIONS = {"ifeq": 1, "ifneq": 1, "ifdef": 1, "ifndef": 1, "else": 0, "endif": -1}
# NAME = value
SETS = Pattern(r"\s*(?:(?:override|export|private)\s+)*([^\s:=+?!]+)\s*(:{0,3}|[+?!])=\s*")
MAX_WORK = 80_000                # steps while a Makefile is read, of some microseconds each


class Makefile:
    """The variables and rules of a Makefile, as far as they decide which commands run. Nobody knows here which branch of an
    ifeq make takes: a variable that is set there may have the value from before as well."""

    def __init__(self, text, given, load):
        """`given`: the variables it gets from outside. `load(name)`: the text of a file that it includes, or an empty one."""
        self.given, self.variables = given, {name: [value.replace("$", "$$")] for name, value in given.items()}
        self.immediate = set()                    # variables whose value is worked out when they are set, with :=
        self.rules = []                           # (targets, what they need, command lines)
        self.ran = {}                             # the commands of $(shell …)
        self.load, self.files = load, list(MAKEFILES)
        self.branches = self.work = 0             # how many ifeq are open; the steps that were made
        self.read(text)

    def read(self, text):
        recipe, block, name, tab = None, None, "", "\t"           # the command lines of the last rule, and the lines of a `define`
        for line in re.sub(r"\\\n[\t ]*", " ", text).split("\n"):
            words = line.split()
            if block is not None:
                if words[:1] == ["endef"]:
                    self.set(name, "", "\n".join(block))
                    block = None
                else:
                    block.append(line)
                continue
            if line.startswith(tab) and recipe is not None:
                recipe.append(line[1:])
                continue
            outside = masked(line)
            end = re.search(r"(?<!\\)#|$", outside).start()
            colon = outside.find(":", 0, end)
            own = SETS.match(outside, 0, end)
            special = own
            if not own and colon >= 0:            # TARGET: NAME = value
                special = SETS.match(outside, re.compile(":*").match(outside, colon).end(), end)
            if words[:1] == ["define"] and len(words) > 1:
                name, block = words[1], []
            elif words and words[0] in CONDITIONS:
                self.branches += CONDITIONS[words[0]]
                self.expand(line[:end])
            elif words and words[0] in ("include", "-include", "sinclude"):
                self.include(self.words(line[:end].partition("include")[2]))
            elif special:
                for name in self.expand(line[special.start(1):special.end(1)]):
                    self.set(name, special.group(2), line[special.end():end], only=not own)
                    tab = line[special.end():end][:1] or "\t" if name == ".RECIPEPREFIX" else tab
            elif colon >= 0:
                semicolon = outside.find(";", colon)
                recipe = [line[semicolon + 1:]] if semicolon >= 0 else []
                self.rules.append((self.words(line[:colon]), self.words(line[colon:semicolon if 0 <= semicolon < end else end].lstrip(":")), recipe))
            else:
                self.expand(line[:end])

    def include(self, names):
        for name in names:
            if name not in self.files:
                self.files.append(name)
                self.read(self.load(name))

    def set(self, name, how, value, only=False):
        """`how`: what stands before the =. `only`: it counts for one target."""
        known, value = self.variables.get(name, []), value.strip()
        self.immediate |= {name} if how[:1] in (":", "!") else set()
        if how == "!":                            # NAME != command
            value = "$(shell %s)" % value
        given = [text.replace("$", "$$") for text in self.expand(value)] if name in self.immediate else [value]
        if how == "+" and known:
            given = [k + " " + g for k in known for g in given]
        if self.branches or only or how == "?" or name in self.given:             # then what it was before is still possible
            given = known + given
        self.variables[name] = list(dict.fromkeys(given)) if len(given) <= MAX_CHOICES else [HOLE]

    # -- expansion ---------------------------------------------------------
    def expand(self, text, own=None, inside=()):
        """Every text that this can become, with \u2026 for what nobody can know before it runs. `own`: what $@, $< and the like may
        stand for; `inside`: the variables that are being expanded."""
        parts, at = [], 0
        self.step(len(text) / 1000 + (text.count("(") + text.count("{")) / 10)
        for start, end, name in references(text):
            parts += [[text[at:start]], ["$"] if name == "$" else self.values(name, own or {}, inside)]
            at = end
        return self.joined(parts + [[text[at:]]])

    def joined(self, parts, between=""):
        """Every text that these parts make, each of which may have several forms. When that would be too many, … stands for the last."""
        many, forms = 1, []
        for part in parts:
            part = list(dict.fromkeys(part))
            part = part if many * len(part) <= MAX_CHOICES else [HOLE]
            many *= len(part)
            forms.append(part)
        texts = [between.join(chosen) for chosen in itertools.product(*forms)]
        self.step(sum(map(len, texts)) / 1000)
        return texts

    def step(self, more=0):
        self.work += 1 + more
        if self.work > MAX_WORK:
            raise Unreadable("a build file does too much to check")

    def words(self, text):
        return [word for form in self.expand(text) for word in form.split()]

    def values(self, name, own, inside):
        """What may stand for $name: what a function gives, or the values of a variable. What is not set here comes from the environment."""
        if name is None:
            return [HOLE]
        call = re.match(r"([({])\s*([a-z-]+)[ \t]+(.*).", name, re.S)
        if call:
            return self.function(call.group(2), arguments(call.group(3), ARGUMENTS.get(call.group(2), 1), call.group(1)), own, inside)
        out = []
        for name in self.expand(name[1:-1], own, inside) if name[0] in "({" else [name]:
            variable, _, change = name.partition(":")
            old, _, new = change.partition("=")   # $(SOURCES:.c=.o)
            if name in own or variable in inside:
                out += own.get(name, [HOLE])
                continue
            found = [text for value in self.variables.get(variable, []) for text in self.expand(value, own, inside + (variable,))]
            found = found or [BUILT_IN.get(variable) or ("${%s}" % variable if re.fullmatch(r"[A-Za-z_]\w*", variable) else HOLE)]
            out += [" ".join(w[:-len(old)] + new if w.endswith(old) else w for w in text.split()) if old else text for text in found]
        return out

    def function(self, name, parts, own, inside):
        if name == "foreach" and len(parts) == 3:
            words = [word for text in self.expand(parts[1], own, inside) for word in text.split()]
            return self.joined([self.expand(parts[2], {**own, variable: [word]}, inside)
                                for variable in self.expand(parts[0], own, inside) for word in words], " ")
        forms = [self.expand(part, own, inside) for part in parts]
        if name in ("if", "or", "and"):           # any of them, or nothing
            return [text for form in forms[name == "if":] for text in form] + [""]
        if name == "call":
            own = {**own, **{str(n): form for n, form in enumerate(forms)}}
            return [text for f in forms[0] if f not in inside for value in self.variables.get(f, [HOLE])
                    for text in self.expand(value, own, inside + (f,))] or [HOLE]
        if name == "shell":
            self.ran.update(dict.fromkeys(forms[0]))
            return ["$(%s)" % text for text in forms[0]]
        if name == "eval":
            for text in forms[0]:
                self.read(text)
        if name in ("eval", "info", "warning", "error"):
            return [""]
        return [text_function(name, text.split("\0")) for text in self.joined(forms, "\0")]

    # -- what runs ---------------------------------------------------------
    def commands(self, goals):
        """The command lines that `make GOALS` runs, those included that it runs while it reads the file."""
        rules = {}
        for targets, needs, recipe in self.rules:
            for name in targets:                  # .c.o: is an old way to write %.o: %.c
                rules.setdefault(re.sub(r"^\.\w+(\.\w+)$", r"%\1", name), []).append((needs, recipe))
        patterns = [name for name in rules if "%" in name]
        first = [name for name in rules if "%" not in name and not re.fullmatch(r"\.[\w.-]+", name)][:1]
        goals = goals or (self.words("$(.DEFAULT_GOAL)") if ".DEFAULT_GOAL" in self.variables else first)
        # It grows on the way. A rule that makes the Makefile itself always runs.
        todo, seen, out = [(name, ()) for name in goals + self.files], set(), []
        for name, used in todo:
            if name in seen:
                continue
            seen.add(name)
            self.step(len(patterns) / 50)
            found = [("", used, rule) for rule in rules.get(name, [])]
            if not any(recipe for _, _, (_, recipe) in found):     # a pattern is used once on the way to a file: `%: %.sh`
                found += [(name[len(a):len(name) - len(b)], used + (p,), rule) for p in patterns for a, _, b in [p.partition("%")]
                          if len(name) >= len(a + b) and name.startswith(a) and name.endswith(b) and p not in used for rule in rules[p]]
            for stem, used, (needs, recipe) in found or [("", used, rule) for rule in rules.get(".DEFAULT", [])]:
                needs = [n.replace("%", stem) for n in needs]
                todo += [(n, used) for n in needs]
                own = {"@": [name], "*": [stem], "<": ["".join(needs[:1])], "^": [" ".join(needs)], "+": [" ".join(needs)], "?": [" ".join(needs)]}
                for line in ["\n".join(recipe)] if ".ONESHELL" in rules else recipe:
                    out += [text.lstrip("@+- \t") for text in self.expand(line, own)]
        out = [line for line in out + list(self.ran) if line.strip()]
        shells = [word for word in self.words("$(SHELL)") if word[0] != "-" and program(word) != "env"]
        others = [s for s in shells if program(s) not in SHELLS]
        return (out if len(others) < len(shells) else []) + ["%s -c %s" % (s, shlex.quote(line)) for s in others for line in out]


def references(text):
    """Each $X, $(…) and ${…} in a text of a Makefile: where it begins, where it ends, and what follows the $; None if it never ends."""
    at = text.find("$")
    while 0 <= at < len(text) - 1:
        opening, end = text[at + 1], at + 2
        if opening in "({":
            depth, end = 1, None
            for m in re.compile(r"[()]" if opening == "(" else "[{}]").finditer(text, at + 2):
                depth += 1 if m.group() == opening else -1
                if depth == 0:
                    end = m.end()
                    break
        yield at, end or len(text), end and text[at + 1:end]
        at = text.find("$", end or len(text))


def masked(text):
    """The text with an x for each character of its references, to see what stands outside them."""
    out, at = [], 0
    for start, end, _ in references(text):
        out += [text[at:start], "x" * (end - start)]
        at = end
    return "".join(out) + text[at:]


def arguments(text, most, opening):
    """The arguments of a function of make: the text cut at the commas that are not in parentheses."""
    out, depth, at = [], 0, 0
    for m in re.finditer(r"[(),]" if opening == "(" else "[{},]", text):
        if m.group() != ",":
            depth += 1 if m.group() == opening else -1
        elif depth == 0 and len(out) < most - 1:
            out.append(text[at:m.start()])
            at = m.end()
    return out + [text[at:]]


def text_function(name, given):
    """What a function of make turns these texts into."""
    words = given[-1].split()
    if name in ("strip", "sort"):
        return " ".join(words)
    if name in ("firstword", "lastword"):
        return "".join(words[:1] if name == "firstword" else words[-1:])
    if name == "subst" and len(given) == 3:
        return given[2].replace(given[0], given[1])
    if name in ("addprefix", "addsuffix"):
        return " ".join(given[0] + w if name == "addprefix" else w + given[0] for w in words)
    return HOLE


def package_scripts(text, words):
    """The scripts of a package.json, deno.json or composer.json that these words run, and those before and after them."""
    try:
        data = json.loads(text.lstrip("\ufeff"))
    except (ValueError, RecursionError):
        raise Unreadable("a file with the scripts of this project is not written as JSON") from None
    scripts = {}
    for key in ("scripts", "tasks"):
        if isinstance(data, dict) and isinstance(data.get(key), dict):
            scripts.update(data[key])
    names = {}                                    # in the order in which they run
    for word in words or ["install"]:
        for goal in [re.sub(r"^(?:npm|yarn|pnpm|bun|node):", "", word)] + ALSO_RUNS.get(word, "").split():
            for name in fnmatch.filter(scripts, goal) if "*" in goal else ["pre" + goal, goal, "post" + goal]:
                names[name] = None
    out = []
    for script in [scripts[name] for name in names if name in scripts]:
        for line in script if isinstance(script, list) else [script.get("command") if isinstance(script, dict) else script]:
            if isinstance(line, str):             # composer writes `@php x` for php, and `@test` for another of its scripts
                out.append(re.sub(r"^@(?:(php|composer)\b\s*)?", lambda m: (m.group(1) or "composer") + " ", line))
    return out
