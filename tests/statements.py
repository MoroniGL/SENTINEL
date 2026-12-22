"""Which statement of the rules an answer rests on.

A rule that no test needs can be weakened without anybody noticing. So for every
statement that adds a finding there has to be a case that would fail if the statement
were gone, and for every one that refuses, a case that would fail if it only asked.
This does the weakening on paper: it notes which statement made which finding, and
works out what the answer would have been. That takes a second, not an hour."""
import ast
import contextlib
import os
import sys
from unittest import mock

from helpers import SKILL
from sentinel_core import decide as decide_module
from sentinel_core.context import LEVEL

CORE = os.path.join(SKILL, "scripts", "sentinel_core")
FILES = ("commands.py", "decide.py", "files.py", "inline.py", "network.py", "scripts.py", "system.py", "tools.py")


def weaknesses():
    """{((file, line, column), "is gone" or "only asks"): the statement in one line}, for each self.add and self.ask_command."""
    out = {}
    for name in FILES:
        with open(os.path.join(CORE, name), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        inside = {id(n) for f in ast.walk(tree) if isinstance(f, ast.FunctionDef) and f.name == "ask_command" for n in ast.walk(f)}
        for n in ast.walk(tree):
            if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("add", "ask_command")
                    and isinstance(n.func.value, ast.Name) and n.func.value.id == "self") or id(n) in inside:
                continue
            where, text = (name, n.lineno, n.col_offset), " ".join(ast.unparse(n).split())[:150]
            out[where, "is gone"] = text
            if n.func.attr == "add" and not (isinstance(n.args[0], ast.Constant) and n.args[0].value == "ask"):
                out[where, "only asks"] = text
    return out


def _caller():
    """The statement that is adding a finding right now, as (file, line, column)."""
    frame = sys._getframe(2)
    while frame.f_code.co_name == "ask_command" or frame.f_code.co_filename == __file__:
        frame = frame.f_back
    line, _, column, _ = list(frame.f_code.co_positions())[frame.f_lasti // 2]
    return os.path.basename(frame.f_code.co_filename), line, column


class Traced(decide_module.Rules):
    """The rules, with a note at every finding of the statement that made it."""
    decisions = []                               # every decision taken while traced() is on: [(level, rule, statement)]

    def add(self, *args, **kwargs):
        n = len(self.d.findings)
        super().add(*args, **kwargs)
        self.made_by = getattr(self, "made_by", []) + [_caller()] * (len(self.d.findings) - n)

    def finish(self):
        d = super().finish()
        self.decisions.append([(f.level, f.rule, by) for f, by in zip(d.findings, getattr(self, "made_by", []), strict=True)])
        return d


@contextlib.contextmanager
def traced():
    Traced.decisions.clear()
    with mock.patch.object(decide_module, "Rules", Traced):
        yield Traced.decisions


def level_of(found):
    return max((f[0] for f in found), key=LEVEL.get, default="pass")


def noticed(found, satisfied):
    """The weaknesses that a case would notice, when `satisfied(findings)` says whether it is content."""
    out = set()
    for by in {f[2] for f in found}:
        if not satisfied([f for f in found if f[2] != by]):
            out.add((by, "is gone"))
        if not satisfied([("ask",) + f[1:] if f[2] == by else f for f in found]):
            out.add((by, "only asks"))
    return out
