"""What this machine has accepted.

policy.toml and learned.jsonl can change while nobody means to change a rule: by a
script, by the checkout of someone's branch, by a merge that drops a line. So a
change that makes the rules stricter counts at once, and by itself. A change that
makes them looser waits, however it got into the files, until a person says
`sentinel.py accept`. What SENTINEL changes itself has a person's yes already.

To know the difference, floor.json remembers the settings that were in force, the
approvals that were accepted, and a copy of every restriction that was learned.
"""
from __future__ import annotations

import json
import os

from . import records
from .common import digest
from .policy import difference
from .store import Learned, atomic_write, read_json


def load(policy, store):
    """(the learned rules, what this machine has accepted): together with the policy, everything that counts here."""
    at_home = policy.state == policy.home
    learned = Learned(store.learned_path, follow=at_home)
    if policy.foreign:
        learned.add_others(Learned(os.path.join(policy.foreign, "learned.jsonl"), stranger=True), "F")
    if not at_home:                                  # what you block at home is blocked in a trusted project too
        learned.add_others(Learned(os.path.join(policy.home, "learned.jsonl")), "H")
    return learned, Floor(store, policy, learned)


class Floor:
    def __init__(self, store, policy, learned):
        self.store, self.path, self.policy, self.learned = store, store.floor_path, policy, learned
        self.known = read_json(self.path)
        # Nothing to compare with: the rules are taken as they are, and the person is told. A damaged file is no first time.
        first = self.known is None and not os.path.lexists(self.path)
        known = self.known or {}
        policy.settle(None if first else known.get("policy") or {})
        learned.accepted = {records.mark(r) for r in learned.waiting()} if first else set(known.get("ok") or [])
        learned.made = set(known.get("made") or [])
        for r in filter(None, map(records.check, known.get("rules") or [])):
            mine = learned.records.get(r["id"])
            both = r if mine is None else records.stronger(mine, r)
            if learned.holds(r) and both is not mine:
                learned.kept[r["id"]] = both
        self.told, self.untold = known.get("told", ""), first or known.get("untold") is True

    def waiting(self):
        """What is looser in the files than in what was accepted, in words for people."""
        return ["policy.toml: " + difference(*w) for w in self.policy.waits] + \
               ["learned.jsonl: " + records.describe(r) for r in self.learned.waiting()] + \
               ["learned.jsonl no longer has: " + records.describe(r) for r in self.learned.kept.values()]

    def brought(self):
        """What the files loosened when this machine saw them for the first time. A person hears it once, whichever event comes first."""
        if not self.untold:
            return []
        self.untold = False
        return ["policy.toml: " + difference(*w) for w in self.policy.brings()] + \
               ["learned.jsonl: " + records.describe(r) for r in self.learned.records.values() if records.loosens(r)]

    def news(self):
        """What a person has not heard yet about rules that got looser; None when there is nothing."""
        lines = self.waiting()
        mark = digest(lines) if lines else ""
        news, self.told = lines if mark != self.told else None, mark
        return news or None

    def accept(self):
        """A person agrees with the files as they are now."""
        self.policy.settle(None)
        self.learned.accepted |= {records.mark(r) for r in self.learned.waiting()}
        self.learned.kept.clear()

    def save(self):
        """Remember what counts now. Written after everything else: a crash before it can only leave the rules stricter."""
        said = list(self.learned.records.values())
        rules = [r for r in {**self.learned.records, **self.learned.kept}.values() if r["t"] in records.RESTRICTS and self.learned.holds(r)]
        # What a person took back needs a new yes, should an older file bring it again.
        back = {r["id"][2:] for r in said if r["t"] == "dismissed"} - {r["id"][2:] for r in said if r["t"] != "dismissed" and self.learned.holds(r)}
        accepted = {m for m in self.learned.accepted if m.startswith("D-") or m[2:].partition("@")[0] not in back}
        new = {"policy": (self.known or {}).get("policy") or {} if self.policy.broken else self.policy.accepted,
               "ok": sorted(accepted), "rules": sorted(rules, key=lambda r: r["id"]), "told": self.told,
               "made": sorted(self.learned.made & {records.whole(r) for r in self.learned.records.values() if r["t"] == "proposal"})}
        if self.untold:
            new["untold"] = True
        if new != self.known:
            atomic_write(self.path, json.dumps(new, sort_keys=True))
            self.known = new
