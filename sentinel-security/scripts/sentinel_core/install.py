"""Puts the gateway into a project, or into the user's own Claude Code settings, and takes it out again:
the skill, the hooks that call it and a policy to edit."""
from __future__ import annotations

import copy
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

from . import settings
from .common import Pattern, SentinelError, clean, is_within
from .policy import DEFAULTS, read_policy

SKILL = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
NAME = "sentinel-security"
INSIDE = ".claude/skills/" + NAME
EVENTS = ("SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure", "SubagentStart", "ConfigChange")
# Hooks that others share cannot name an interpreter in full, and a project's settings can put its own python3 first in
# PATH. So the usual folders are searched first, in a statement of its own: `env` would be looked up in that PATH as well.
# /usr/bin comes last because on a Mac its python3 is old, or only opens a window that offers to install one.
SHARED = 'PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:$PATH"; python3'
WAY_OUT = "run its init again, or take the sentinel.py lines out of %s"
PLUGIN_WAY_OUT = "install the plugin again, or run claude plugin disable sentinel@sentinel"
NEW_ENOUGH = "import sys; print(sys.version_info >= (3, 11))"
MANAGED = Pattern(r"/(?:\.pyenv|\.asdf|\.rye|mise|uv)/|^/nix/store/")       # Pythons that other tools add and delete


def hooks(folder, python=SHARED, way_out=WAY_OUT % ".claude/settings.json"):
    """The hook settings for a gateway whose skill folder is `folder` (a shell expression). `way_out`: how a person gets rid of it."""
    out = {}
    for event in EVENTS:
        hook = {"type": "command", "command": "%s -I %s/scripts/sentinel.py hook" % (python, folder), "timeout": 15}
        # Python ends with 2 when a file is missing, and to Claude Code 2 means no, to a prompt too. Without an answer from
        # SENTINEL only calls and changes of the settings are refused, so that a person can still ask what is wrong.
        if event == "PreToolUse":
            text = "SENTINEL gave no answer, so nothing runs. If its files or its Python are missing, a person has to %s " \
                   "and start a new session." % way_out
            # Claude Code shows a person only the first line of an error, so the shell and Python must not complain before us.
            path, name = python.rpartition("; ")[::2]
            hook["command"] = "%scommand -v %s >/dev/null && test -f %s/scripts/sentinel.py && %s -I %s/scripts/sentinel.py hook || { echo %s >&2; exit 2; }" % (
                path and path + "; ", name, folder, name, folder, shlex.quote(text))
            hook["onFailure"] = "block"
        else:
            hook["command"] += " || exit 2" if event == "ConfigChange" else " || exit 1"
        out[event] = [{"matcher": "*", "hooks": [hook]} if "ToolUse" in event else {"hooks": [hook]}]
    return out


class Place:
    """Where one installation lives: in a project, or for the user in the folder that holds their own settings."""

    def __init__(self, folder, user):
        """`folder` is the project, or the home folder when `user` is set."""
        self.folder, home = os.path.realpath(folder), os.path.expanduser("~")
        if not os.path.isdir(self.folder):
            raise SentinelError("%s is not a folder" % clean(self.folder))
        inside = os.path.join(self.folder, ".claude")
        # The settings in the home folder hold for every project. A line for one project there would lock Claude Code in all others.
        self.user = user or self.folder == os.path.realpath(home) or os.path.realpath(inside) == os.path.realpath(settings.config_dir())
        self.config = settings.config_dir(self.folder if user else home)
        self.skill = os.path.join(self.config if self.user else inside, "skills", NAME)
        self.settings = [os.path.join(self.config, "settings.json")] if self.user else settings.files(self.folder)[1:]
        self.state = os.path.join(self.folder if user or not self.user else home, ".sentinel")
        self.policy = os.path.join(self.state, "policy.toml")
        for path in [] if self.user else [self.skill, self.policy] + self.settings:
            if not is_within(os.path.realpath(path), self.folder):          # the link came with the project
                raise SentinelError("a link in this project leads out of it: %s is really %s. Nothing was changed"
                                    % (clean(path), clean(os.path.realpath(path))))


# --------------------------------------------------------------------------
# Putting it in
# --------------------------------------------------------------------------
def init(folder, user=False):
    """Install into a project folder, or for every project of the user when `user` is set (`folder` is then the home folder).
    Run again from a newer download, it updates. Returns what was done, one line each. A policy that exists is never changed."""
    at, done = Place(folder, user), []
    path = at.settings[0]
    text, data = settings.read(path)
    before = copy.deepcopy(data)
    if not isinstance(data.get("hooks", {}), dict) or not all(isinstance(v, list) for v in data.get("hooks", {}).values()):
        raise SentinelError("%s does not look like Claude Code settings" % path)
    for event in EVENTS:
        if settings.broken(data, event):
            raise SentinelError("%s has an entry under %s that Claude Code cannot read, so it would ignore SENTINEL's as well. "
                                "Repair that first" % (path, event))
    python, remark = interpreter() if at.user else (None, "")
    call = shlex.quote(python) if at.user else SHARED
    try:
        done.append(put_skill(at, call))
        if os.path.exists(at.policy):
            done += differences(at.policy)
        else:
            os.makedirs(at.state, mode=0o700 if at.user else 0o755, exist_ok=True)
            shutil.copyfile(os.path.join(SKILL, "assets", "policy.example.toml"), at.policy)
            done.append("wrote a policy to edit: %s" % at.policy)
        settings.take_out(data)
        lines = hooks(shlex.quote(at.skill), call, WAY_OUT % settings.shown(path)) if at.user else hooks('"$CLAUDE_PROJECT_DIR"/' + INSIDE)
        for event, entries in lines.items():
            data.setdefault("hooks", {}).setdefault(event, []).extend(entries)
        if data != before:
            settings.write(os.path.realpath(path), text, data, 0o600 if at.user else 0o644)
    except (OSError, ValueError) as exc:
        raise SentinelError("it stopped halfway: %s. Done until then: %s" % (clean(exc), "; ".join(done) or "nothing"))
    done.append("connected the hooks in %s" % path)
    done.append("its commands start with: python3 %s" % shlex.quote(os.path.join(at.skill, "scripts", "sentinel.py")))
    done += ["the hooks run with %s%s" % (python, remark)] if at.user else about_projects(at.folder)
    if at.user and not user:
        done.insert(0, "this folder holds your own settings, so SENTINEL was installed for all your projects, as with --user")
    state, lines = settings.connection(at.folder, at.config, os.path.join(at.skill, "scripts"))
    return done + ["but %s" % line for line in lines if state == "off"]


def put_skill(at, call):
    """Copy the program beside the old one, try it, and swap the two. Nothing of the old one stays, no session meets half a
    copy, and a version that does not start here or does not accept the policy leaves everything as it was."""
    real, there = os.path.realpath(at.skill), os.path.exists(at.skill)
    if real == SKILL:
        return "the skill in %s is the one you started, so nothing was copied" % at.skill
    if is_within(real, SKILL) or is_within(SKILL, real):
        raise SentinelError("%s and the SENTINEL you started, %s, lie inside each other. Name the folder of your project" % (at.skill, SKILL))
    if not is_a_copy(at.skill):
        raise SentinelError("%s is not a copy that init made. Move it away first" % at.skill)
    os.makedirs(os.path.dirname(at.skill), exist_ok=True)
    work = tempfile.mkdtemp(prefix=".%s-" % NAME, dir=os.path.dirname(at.skill))
    new, old = os.path.join(work, "new"), os.path.join(work, "old")
    try:
        shutil.copytree(SKILL, new, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        run = subprocess.run(["sh", "-c", "%s -I -B %s/scripts/sentinel.py check ls --project %s" % (call, shlex.quote(new), shlex.quote(at.folder))],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        if run.returncode:
            raise SentinelError("this version does not work here: %s. %s" % (
                clean(run.stderr.replace("sentinel: ", ""), 400), "The one that was installed is still in place" if there else "Nothing was installed"))
        if os.path.lexists(at.skill):
            os.rename(at.skill, old)
        try:
            os.rename(new, at.skill)
        except OSError:
            if os.path.lexists(old):
                os.rename(old, at.skill)
            raise
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return "%s the skill in %s" % ("updated" if there else "put", at.skill)


def is_a_copy(folder):
    """Is this what init made, or nothing worth keeping? Not so a clone of the repository, or a skill of the person's own."""
    if not os.path.exists(folder):
        return True
    if os.path.isdir(folder) and all(n.endswith(".pyc") for _, _, names in os.walk(folder) for n in names):
        return True                      # git leaves byte code behind when it takes a folder away
    try:
        with open(os.path.join(folder, "SKILL.md"), encoding="utf-8", errors="replace") as fh:
            ours = re.search(r"^name: %s\s*$" % NAME, fh.read(2000), re.M)
    except OSError:
        return False
    return bool(ours) and not os.path.exists(os.path.join(folder, ".git"))


def interpreter():
    """(the Python for the user's hooks, a remark about it). It has to work in every project and for years, so it is never
    the one of a virtual environment, which gets deleted, and which the agent may change."""
    python = sys.executable
    if sys.prefix != sys.base_prefix:
        base = [getattr(sys, "_base_executable", None), os.path.join(sys.base_prefix, "bin", "python%d.%d" % sys.version_info[:2])]
        python = next((p for p in base if p and p != sys.executable and _runs(p)), None)
    if not python:
        raise SentinelError("the Python behind this virtual environment was not found. Run init with another one, such as /usr/bin/python3")
    if os.path.isdir(os.path.join(sys.base_prefix, "conda-meta")) or MANAGED.search(os.path.realpath(python)):
        return python, ". It belongs to a tool that manages Pythons: if that tool deletes it, no call runs until you run init with another one"
    return python, ""


def _runs(python):
    try:
        return subprocess.check_output([python, "-I", "-c", NEW_ENOUGH], stdin=subprocess.DEVNULL, timeout=20).strip() == b"True"
    except (OSError, subprocess.SubprocessError):
        return False


def about_projects(folder):
    """What a person has to know about an installation in one project."""
    lines, above = ["it works only in sessions that are started in exactly this folder: %s" % folder], folder
    while above != "/" and not os.path.exists(os.path.join(above, ".git")):
        above = os.path.dirname(above)
    if above not in ("/", folder):
        lines.append("this folder is a part of the repository %s; a session started there is not guarded by this" % above)
    return lines + ["the licence does not allow passing this copy of SENTINEL on to others (see LICENSE in the skill folder)"]


def differences(policy):
    """Where a person's policy says something else than the defaults of this version, which do not reach those settings."""
    lines = []
    for section, values in read_policy(policy).items():
        for key, value in values.items():
            default = DEFAULTS[section][key]
            if isinstance(default, list):
                missing = clean(", ".join(v for v in default if v not in value), 300)
                if missing:
                    lines.append("your %s leaves out of [%s] %s what this version has there: %s" % (policy, section, key, missing))
            elif value != default:
                lines.append("your %s says %s for [%s] %s; this version has %s there" % (policy, value, section, key, default))
    return lines


# --------------------------------------------------------------------------
# Taking it out
# --------------------------------------------------------------------------
def remove(folder, user=False):
    """Undo init: first the lines in the settings, because lines without the program lock Claude Code, then the program.
    Returns what was done, one line each. The policy and what was learned stay."""
    at, done = Place(folder, user), []
    found = [(path, *settings.read(path)) for path in at.settings]          # all of them can be read, or nothing changes
    try:
        for path, text, data in found:
            if settings.take_out(data):
                if not data["hooks"]:
                    del data["hooks"]
                settings.write(os.path.realpath(path), text, data, 0o600)
                done.append("took SENTINEL's lines out of %s" % path)
        if os.path.lexists(at.skill):
            still = settings.callers(settings.files(at.folder, at.config), at.skill, at.folder)
            why = "it is a link" if os.path.islink(at.skill) else "%s still calls it" % ", ".join(map(settings.shown, still)) if still else \
                "" if is_a_copy(at.skill) else "it is not a copy that init made"
            if not why:
                shutil.rmtree(at.skill)
            done.append("left %s in place, because %s" % (at.skill, why) if why else "deleted %s" % at.skill)
    except (OSError, ValueError) as exc:
        raise SentinelError("it stopped halfway: %s. Done until then: %s" % (clean(exc), "; ".join(done) or "nothing"))
    state, lines = settings.connection(at.folder, at.config, os.path.join(at.skill, "scripts"))
    rest = ["SENTINEL is still connected here: %s To remove it: %s" % (line, "claude plugin uninstall sentinel@sentinel" if "the plugin" in line else
                                                                       "sentinel.py remove --user" if not at.user else "sentinel.py remove %s" % at.folder)
            for line in lines if state == "connected"]
    if not done:
        raise SentinelError(" ".join(["there is nothing in %s that init put there." % os.path.dirname(at.settings[0])] + rest))
    if os.path.isdir(at.state):
        done.append("kept your policy and what was learned, in %s" % at.state)
    return done + rest + ["start a new session now: an open one keeps its hooks, and without the program they refuse every call"]
