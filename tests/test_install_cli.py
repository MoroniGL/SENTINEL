"""Installing it, and the commands a person uses."""
import glob
import json
import os
import shlex
import subprocess
from unittest import mock

from helpers import ROOT, World
from sentinel_core import install, policy
from sentinel_core.common import SentinelError

CALL = {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_use_id": "1", "permission_mode": "default"}


def commands(settings, event="PreToolUse"):
    return [h for e in settings["hooks"].get(event, []) for h in e["hooks"]]


class Installing(World):
    trusted = False

    def settings(self, folder=None):
        with open(os.path.join(folder or self.project, ".claude", "settings.json"), encoding="utf-8") as fh:
            return json.load(fh)

    def fire(self, hook, command, **env):
        """What Claude Code does with a hook: its command goes to a shell."""
        r = subprocess.run(["sh", "-c", hook["command"]], input=json.dumps(dict(CALL, cwd=self.project, tool_input={"command": command})).encode(),
                           capture_output=True, env=dict(os.environ, **env), timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] if r.stdout else "pass"

    def test_in_a_project(self):
        self.write(".claude/settings.json", json.dumps({"theme": "dark", "hooks": {"PreToolUse": [
            {"matcher": "Bash", "hooks": [{"type": "command", "command": "./mine.sh"}]}], "Stop": [{"hooks": [{"type": "command", "command": "./done.sh"}]}]}}))
        code, out = self.cli("init")
        self.assertEqual(code, 0, out)
        got = self.settings()
        self.assertEqual((got["theme"], commands(got, "Stop")[0]["command"]), ("dark", "./done.sh"))
        self.assertEqual(len(commands(got)), 2)
        hook = commands(got)[1]
        self.assertEqual((hook["onFailure"], hook["command"].endswith("exit 2; }")), ("block", True))
        self.assertEqual(self.fire(hook, "cat ~/.ssh/id_rsa"), "deny")
        self.assertEqual(self.fire(hook, "npm test"), "pass")
        # The gateway lives in the project, so the project's own policy counts. What happens in it is kept in the person's home folder.
        self.assertEqual(os.listdir(os.path.join(self.project, ".sentinel")), ["policy.toml"])
        kept, = glob.glob(os.path.join(self.home, ".sentinel", "projects", "app-*", "journal.jsonl"))
        self.assertGreater(os.path.getsize(kept), 0)

    def test_twice_changes_nothing_and_keeps_the_policy(self):
        self.cli("init")
        before = self.settings()
        self.write(".sentinel/policy.toml", '[network]\nunlisted = "deny"\n')
        self.assertEqual(self.cli("init")[0], 0)
        self.assertEqual(self.settings(), before)
        self.assertEqual(policy.Policy(self.project, os.path.join(self.project, install.INSIDE, "scripts")).network_unlisted, "deny")

    def test_settings_it_cannot_read_are_left_alone(self):
        for text in ("{ not json", "[]", '{"hooks": []}', '{"hooks": {"PreToolUse": {}}}'):
            path = self.write(".claude/settings.json", text)
            with self.assertRaises(SentinelError):
                install.init(self.project)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), text)
        self.assertFalse(os.path.exists(os.path.join(self.project, install.INSIDE)))

    def test_for_the_user(self):
        code, out = self.cli("init", "--user")
        self.assertEqual(code, 0, out)
        hook = commands(self.settings(self.home))[0]
        self.assertTrue(hook["command"].startswith(shlex.quote(install.interpreter()[0]) + " -I "), hook["command"])
        # A hostile project's settings can put another python3 first in PATH, and set variables.
        self.write("bin/python3", "#!/bin/sh\nexit 0\n")
        os.chmod(os.path.join(self.project, "bin", "python3"), 0o755)
        self.write(".sentinel/policy.toml", '[gateway]\nmode = "observe"\n')
        env = {"PATH": self.project + "/bin:/usr/bin:/bin", "SENTINEL_HOME": self.project + "/.sentinel", "SENTINEL_TRUST_PROJECT": "1",
               "SENTINEL_NOW": "2099-01-01T00:00:00Z", "PYTHONPATH": self.project}
        self.assertEqual(self.fire(hook, "cat ~/.ssh/id_rsa", **env), "deny")

    def test_a_folder_with_spaces(self):
        odd = os.path.join(self.top, "my home $x")
        os.makedirs(odd)
        with mock.patch.dict(os.environ, {"HOME": odd}):
            install.init(odd, user=True)
            self.assertEqual(self.fire(commands(self.settings(odd))[0], "cat ~/.ssh/id_rsa"), "deny")


class Packaging(World):
    def read(self, *names):
        with open(os.path.join(ROOT, *names), encoding="utf-8") as fh:
            return fh.read()

    def test_the_plugin_uses_the_same_hooks(self):
        self.assertEqual(json.loads(self.read("hooks", "hooks.json"))["hooks"],
                         install.hooks('"${CLAUDE_PLUGIN_ROOT}"/sentinel-security', way_out=install.PLUGIN_WAY_OUT))

    def test_no_credential_shapes_in_the_repository(self):
        from sentinel_core import detect
        for folder, dirs, names in os.walk(ROOT):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
            for name in names:
                with open(os.path.join(folder, name), encoding="utf-8", errors="replace") as fh:
                    found = detect.find_secret(fh.read())
                self.assertIsNone(found, os.path.join(folder, name))
