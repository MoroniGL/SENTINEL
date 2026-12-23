"""Whether a command could hide from SENTINEL because a shell reads a line in another way: compared with what real shells do."""
import json
import os
import random
import sys
import unittest
from unittest import mock

from helpers import ROOT
from sentinel_core import lexer
from sentinel_core.shell import Reader, Unreadable

sys.path.insert(0, os.path.join(ROOT, "tools"))
import compare_shells  # noqa: E402

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "shells.jsonl"), encoding="utf-8") as fh:
    MEASURED = [json.loads(line) for line in fh if not line.startswith("#")]
SEED = int(os.environ.get("SEED", "11"))


def marks(script):
    """The words that `mark` gets, as SENTINEL reads it; None when it asks a person."""
    reader = Reader("/work/app", "/work/home")
    try:
        reader.read(script)
    except Unreadable:
        return None
    if any(run.dynamic for run in reader.runs):
        return None
    runs = [run for run in reader.runs if run.prog == "mark"]
    return {t for run in runs for a in run.args for t in a.texts} | {" ".join(a.text for a in run.args) for run in runs}


class RealShells(unittest.TestCase):
    def test_what_was_measured(self):
        """On Linux the bash that is still on every Mac does not count, but the zsh does: a script may start one."""
        self.assertGreater(len(MEASURED), 300)
        for mac in (False, True):
            with mock.patch.object(lexer, "AS_ON_MACOS", mac):
                for row in MEASURED:
                    ran = {words for shells, all_words in row["ran"].items() for words in all_words if mac or shells != "bash 3.2"}
                    with self.subTest(row["script"], macOS=mac):
                        found = marks(row["script"])
                        self.assertEqual(found is None, bool(row.get("asks") or mac and row.get("asks on macOS")))
                        self.assertLessEqual(ran, found if found is not None else ran)

    def test_random_scripts(self):
        """With the shells of this machine. `python3 tools/compare_shells.py` does the same for as long as you like."""
        count, live, found = compare_shells.compare(random.Random(SEED), scripts=4000)
        self.assertGreater(live, count / 100)
        self.assertEqual(found, {}, "seed %d" % SEED)


if __name__ == "__main__":
    unittest.main()
