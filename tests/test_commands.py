"""Every line of commands.txt gets the answer that stands before it."""
import os
import re

from helpers import SCRIPT, World
from sentinel_core import corpus
from sentinel_core.policy import Policy
from sentinel_core.store import Learned

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "commands.txt"), encoding="utf-8") as fh:
    LINES = [line for line in fh.read().splitlines() if line and not line.startswith("# ")]
LINE = re.compile(r"(?=.{21} \S)(pass|ask|deny) ([a-z-]*) *(.+)")


class Commands(World):
    def each(self, section):
        begin = LINES.index("## " + section) + 1
        end = next((i for i in range(begin, len(LINES)) if LINES[i].startswith("## ")), len(LINES))
        policy, learned = corpus.ReplayPolicy(Policy(self.project, os.path.dirname(SCRIPT))), Learned("/nonexistent")
        for line in LINES[begin:end]:
            level, rule, command = LINE.fullmatch(line).groups()
            with self.subTest(command):
                d = corpus.replay({"tool": "Bash", "input": {"command": command.replace("⏎", "\n")}}, policy, learned)
                got = next((f.rule for f in d.findings if f.level == d.level), "")
                self.assertEqual((d.level, got), (level, rule), [f.why for f in d.findings])

    def test_code(self):
        self.each("code")

    def test_databases(self):
        self.each("databases")

    def test_names(self):
        self.each("names")

    def test_downloads(self):
        self.each("downloads")

    def test_addresses(self):
        self.each("addresses")

    def test_variables(self):
        self.each("variables")

    def test_edits(self):
        self.each("edits")

    def test_origins(self):
        self.each("origins")

    def test_archives(self):
        self.each("archives")

    def test_editors(self):
        self.each("editors")

    def test_languages(self):
        self.each("languages")

    def test_others(self):
        self.each("others")

    def test_nothing_is_left_out(self):
        self.assertEqual({"test_" + line[3:] for line in LINES if line.startswith("## ")},
                         {name for name in dir(self) if name.startswith("test_") and name != "test_nothing_is_left_out"})
        self.assertEqual(len(LINES), len(set(LINES)))
