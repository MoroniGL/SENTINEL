"""For a program that comes in the same plugin and has hooks of its own: what this gateway makes of a call, and what a piece of code starts.
To ask changes nothing, and nothing of it is written down."""
from __future__ import annotations

from .flow import Flow
from .hook import Gate
from .inline import Inline, at_its_place, prepared


def foreseen(payload):
    """(the answer that this call will get, "pass", "ask" or "deny"; the files that the call itself writes, fetches or copies). When two hooks
    ask about one call, Claude Code shows the person the question of one of them only, and a yes counts for both."""
    gate = Gate(payload)
    gate.load()
    gate.look_again()
    d = gate.judge()
    return gate.verdict(d)[0], sorted(d.leaves[0])


def started_by(code, language="", path=""):
    """The shell commands that a piece of Python, JavaScript and the like would start, as far as they are written out in it, with … for the
    rest. `language`: the program that runs it. `path`: the file that it stands in."""
    finder = Inline.__new__(Inline)                  # this part needs no rules and no session
    return list(dict.fromkeys(finder.commands_in(Flow(prepared(at_its_place(code, path) if path else code)), language)))
