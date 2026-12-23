"""Whether a command could hide from SENTINEL because a shell reads a line in another way: compared with what real shells do."""
import itertools
import json
import os
import random
import sys
import unittest
from unittest import mock

from helpers import ROOT
from sentinel_core import lexer
from sentinel_core.shell import HOLE, Reader, Unreadable

sys.path.insert(0, os.path.join(ROOT, "tools"))
import compare_shells  # noqa: E402

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "shells.jsonl"), encoding="utf-8") as fh:
    MEASURED = [json.loads(line) for line in fh if not line.startswith("#")]
SEED = int(os.environ.get("SEED", "11"))


def marks(script, poor=False):
    """The words that `mark` may get, as SENTINEL reads it, with a HOLE for something that it does not know; None when it asks a person.
    `poor`: in a shell that may know no lists."""
    reader = Reader("/work/app", "/work/home", ())
    reader.poor = poor
    try:
        reader.read(script)
    except Unreadable:
        return None
    if any(run.dynamic for run in reader.runs):
        return None
    runs = [run for run in reader.runs if run.prog == "mark"]
    known = {t for run in runs for a in run.args for t in a.texts} | {
        " ".join(words) for run in runs for words in itertools.islice(itertools.product(*[a.texts for a in run.args]), 1000)}
    return known | {HOLE for run in runs for a in run.args if a.dynamic} | {""}                  # a word may always be empty


class RealShells(unittest.TestCase):
    def test_what_was_measured(self):
        """On Linux the bash that is still on every Mac does not count, but the zsh does: a script may start one."""
        self.assertGreater(len(MEASURED), 300)
        for mac in (False, True):
            with mock.patch.object(lexer, "AS_ON_MACOS", mac):
                for row in MEASURED:
                    ran = {words for shells, all_words in row["ran"].items() for words in all_words if mac or shells != "bash 3.2"}
                    with self.subTest(row["script"], macOS=mac):
                        found = marks(row["script"], row.get("in") == "sh")
                        self.assertEqual(found is None, bool(row.get("asks") or mac and row.get("asks on macOS")))
                        if found is not None and row.get("unsure"):
                            self.assertIn(HOLE, found)
                        elif found is not None:
                            self.assertLessEqual(ran, found)

    def test_random_scripts(self):
        """With the shells of this machine. `python3 tools/compare_shells.py` does the same for as long as you like."""
        count, live, found = compare_shells.compare(random.Random(SEED), scripts=4000)
        self.assertGreater(live, count / 100)
        self.assertEqual(found, {}, "seed %d" % SEED)


if __name__ == "__main__":
    unittest.main()
