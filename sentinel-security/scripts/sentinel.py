#!/usr/bin/env python3
"""Entry point of SENTINEL: the hook that Claude Code calls, and the command line.

This file has to start on old Pythons too, to find a newer one, or to say that there is none.
"""
import os
import sys

NEW_ENOUGH = "import sys; print(sys.version_info >= (3, 11))"


def newer_python():
    """A Python that can run SENTINEL, or None: from the usual folders first, then from PATH. Each has to prove itself before
    it gets the event: one of the right name can be broken, a manager's stand-in, or something a project has put into PATH."""
    import shutil
    import subprocess
    import time
    project, home = [os.path.join(os.path.realpath(p), "") for p in (os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd(), os.path.expanduser("~"))]
    if home.startswith(project):
        project = None                   # a session in the home folder: what lies there is the person's own
    folders = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"]
    folders += [f for f in os.environ.get("PATH", "").split(os.pathsep) if os.path.isabs(f) and f not in folders]
    until = time.time() + 6              # the hook itself has 15 seconds
    for path in [os.path.join(f, name) for f in folders for name in ["python3.%d" % n for n in range(20, 10, -1)] + ["python3"]]:
        if project and path.startswith(project):         # a virtual environment; what its link leads to does not belong to the project
            path = os.path.realpath(path)
        if project and os.path.realpath(path).startswith(project) or not shutil.which(path) or time.time() > until:
            continue
        try:
            said = subprocess.check_output([path, "-I", "-c", NEW_ENOUGH], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
        except (OSError, subprocess.SubprocessError):
            continue
        if said.strip() == b"True":
            return path
    return None


def compiled():
    """The folder for byte code: in the person's home, so that no repository gets any, and none that lies in one is run."""
    folder = os.path.join(os.path.expanduser("~"), ".sentinel")
    if os.path.isabs(folder) and not os.path.isdir(folder):
        try:
            os.mkdir(folder, 0o700)
        except OSError:
            pass
    return os.path.join(folder, "pycache") if os.path.isabs(folder) and os.path.isdir(folder) else os.devnull


if sys.version_info < (3, 11):
    newer = newer_python()
    if newer:
        # The rule is about programs that an outsider names. This one has just shown that it is a Python, and no project brought it.
        # nosemgrep: dangerous-os-exec-audit, dangerous-os-exec-tainted-env-args
        os.execv(newer, [newer, "-I"] + sys.argv)
    message = "SENTINEL needs Python 3.11 or newer; this is %d.%d, and there is no newer one in the usual folders or in PATH. " \
              "Install one, for example from python.org." % sys.version_info[:2]
    if sys.argv[1:2] == ["hook"]:
        import json
        event = json.load(sys.stdin).get("hook_event_name")
        sys.stderr.write(message + " Until then no tool call runs.\n")
        sys.exit(2 if event in ("PreToolUse", "ConfigChange") else 0)
    sys.exit(message)

sys.pycache_prefix = compiled()
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from sentinel_core.cli import main  # noqa: E402  (both have to be set first)

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
