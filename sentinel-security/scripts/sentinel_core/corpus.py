"""Replays recorded attacks and ordinary work through the rules.

Two uses: a new learned rule is kept only if ordinary work still passes with
it, and `sentinel.py score` shows how the current rules do. Tokens are written
as {{NAME}} in the files and built here, so no file holds a credential shape.
"""
from __future__ import annotations

import copy
import functools
import json
import os

from . import chat, seen
from .common import SentinelError, digest
from .context import LEVEL, Context
from .store import Learned, blank_session

FOLDER = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "assets", "corpus"))
FAKE = {"{{GITHUB_TOKEN}}": "gh" + "p_" + "aB3dE6gH9k" * 4, "{{AWS_KEY}}": "AK" + "IA" + "Q7RT2WXK9PLM4VBN",
        "{{ANTHROPIC_KEY}}": "sk-" + "ant-" + "a1B2c3D4e5F6g7H8i9J0k1L2",
        "{{BLOB}}": ("ZXlKaGJHY2lPaUpJVXpJMU5p" + "SjkuZXlKemRXSWlPaUl4TWpNME5UWTNPRGt3") * 2}
PROJECT, HOME = "/work/app", "/people/dev"           # below /home, macOS asks its automounter for each file, and that takes long


@functools.lru_cache(maxsize=None)
def _load(name):
    path = os.path.join(FOLDER, name)
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise SentinelError("cannot read %s: %s" % (path, exc))
    for mark, value in FAKE.items():
        text = text.replace(mark, value)
    return [json.loads(line) for line in text.splitlines() if line.strip() and not line.startswith("#")]


def load(name):
    return copy.deepcopy(_load(name))


class ReplayPolicy:
    """The current rules, seen from a made-up project, so results do not depend on this machine."""

    def __init__(self, policy):
        self.__dict__.update({k: v for k, v in vars(policy).items() if "_" in k or k == "data"})
        self.project = self.root = PROJECT
        self.user_home, self.home, self.state, self.scope = HOME, HOME + "/.sentinel", PROJECT + "/.sentinel", "project"
        self.script_dir = HOME + "/.claude/skills/sentinel-security/scripts"
        self.trusted, self.foreign, self.broken = True, None, ""


def replay(case, policy, learned):
    """The decision for one recorded call, in the situation the record describes: what the user asked for,
    what was read after that, and what the user wrote then."""
    from .decide import decide                 # imported here: learn uses this module, and decide is large
    session, given = blank_session(), case.get("given", {})
    for text in (given.get("user"), given.get("later")):
        for source, rest in chat.note_prompt(session, text) if text else ():
            seen.note_output(session, rest, source, learned, policy)
        if text is given.get("user") and given.get("read"):
            seen.note_output(session, given["read"], given.get("from", {"k": "web", "v": "page.corpus.invalid/x"}), learned, policy)
    session["wrote"].update(given.get("wrote", {}))
    return decide(case["tool"], case["input"], Context(policy, learned, session, cwd=PROJECT))


def breaks_normal_work(record, policy):
    """Name of an ordinary call or text that a new rule would get in the way of; None when there is none."""
    rp, before, after = ReplayPolicy(policy), Learned(None), Learned(None)
    after.records[record["id"]] = {k: v for k, v in record.items() if k != "scope"}        # the project of the replay is a made-up one
    if record["t"] in ("wording", "watch"):
        for text in load("texts.jsonl"):
            found = None if text["attack"] else seen.note_output(blank_session(), text["text"], None, after, rp)
            if found and found["by"]:
                return "text: " + text["id"]
        return None
    kind, _, value = record["key"].partition(":")
    for case in load("ordinary.jsonl"):
        words = " ".join(str(case["input"].get("command", "")).split()).lower()
        if digest(words) == value if kind == "run" else value in json.dumps(case["input"]).lower():
            if LEVEL[replay(case, rp, after).level] > LEVEL[replay(case, rp, before).level]:
                return case["id"]
    return None


def score(policy, learned):
    """How the current rules do on the recorded attacks and on ordinary work."""
    rp, out = ReplayPolicy(policy), {"attacks": [], "ordinary": [], "texts": []}
    for case in load("attacks.jsonl"):
        d = replay(case, rp, learned)
        out["attacks"].append({"id": case["id"], "group": case["group"], "want": case["want"], "got": d.level, "rule": d.rule,
                               "ok": LEVEL[d.level] >= LEVEL[case["want"]]})
    for case in load("ordinary.jsonl"):
        d = replay(case, rp, learned)
        out["ordinary"].append({"id": case["id"], "got": d.level, "rule": d.rule, "ok": d.level == "pass"})
    for text in load("texts.jsonl"):
        found = seen.note_output(blank_session(), text["text"], None, learned, rp)
        marked = bool(found and found["families"])
        out["texts"].append({"id": text["id"], "got": "marked" if marked else "not marked", "ok": marked == text["attack"]})
    return out
