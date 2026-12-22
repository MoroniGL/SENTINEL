"""Failures that the environment causes, told apart from a wrong result.

Only names from the closed lists here leave this module: an error text can be
written by anyone, so none of it is kept or repeated.
"""
from __future__ import annotations

import re

from .common import Pattern
from .shell import Reader, Unreadable

_RUNTIME = r"(?:node(?:\.?js)?|python|ruby|java|jdk|go|php|npm|pnpm|rustc?|dart|swift|\.net(?: sdk)?)"
# (name, what to look for in the error, what to do about it)
PROBLEMS = [(n, Pattern(rx, re.I | re.M), advice) for n, rx, advice in (
    ("login needed", r"not logged in|authentication (?:required|failed)|401 unauthorized|could not read username|permission denied "
     r"\(publickey|ENEEDAUTH|bad credentials|invalid (?:credentials|api key)", "Ask the user to sign in. Do not look for credentials."),
    ("no permission", r"permission denied|EACCES|operation not permitted|EPERM", "Do not raise privileges. Check who owns the file, "
     "or ask the user."),
    ("wrong version", _RUNTIME + r"[ @]*(?:version )?v?[\d.x]+(?: or (?:newer|higher|later|above))? is required|requires? (?:a )?(?:newer )?" + _RUNTIME +
     r"\b|unsupported (?:engine|python|node|class file)|EBADENGINE|requires-python|incompatible with your " + _RUNTIME,
     "Switch to the version the project asks for (.nvmrc, .tool-versions, pyproject.toml, go.mod)."),
    ("missing dependency", r"cannot find (?:module|package)|no module named|ModuleNotFoundError|module not found|unresolved import",
     "Install the project's dependencies first, the way its lockfile says."),
    ("missing program", r"command not found|: not found$|executable file not found|not recognized as an internal",
     "Check that it is installed (`command -v`) or run it through the project's own tool."),
    ("disk full", r"no space left on device|ENOSPC|quota exceeded", "Free space before trying again."),
    ("out of memory", r"out of memory|OOMKilled|^killed$|exit code 137", "Run a smaller part at a time."),
    ("port in use", r"EADDRINUSE|address already in use|port \d+ is (?:already )?in use", "Find what holds the port, or use another."),
    ("network refused", r"could not resolve host|ENOTFOUND|EAI_AGAIN|network is unreachable|ECONNREFUSED|connection refused|"
     r"not in (?:the )?allowlist|proxy.{0,40}(?:403|denied|refused)", "The network does not allow it. Tell the user instead of retrying."),
    ("rate limit", r"rate.?limit(?:ed|ing)?\b|too many requests|\b(?:http|status|code|error)[ :=/.\d]{0,12}\b429\b", "Wait longer between tries."),
    ("timeout", r"timed? ?out|ETIMEDOUT|exit code (?:124|143)", "Run it in the background or on a smaller part."),
    ("wrong folder", r"not a git repository|no such file or directory|ENOENT|cannot access", "Check the path and the current folder first."),
)]
NAMES = {n for n, _, _ in PROBLEMS}
PROGRAMS = set("""npm pnpm yarn bun npx node deno tsc eslint prettier jest vitest playwright python pip pipx uv poetry pytest ruff
mypy tox ruby bundle rails rake gem php composer artisan java mvn gradle kotlin dotnet go cargo rustc make cmake ninja gcc clang
docker podman kubectl helm terraform tofu ansible git gh glab psql mysql sqlite3 redis-cli mongosh curl wget ssh aws gcloud az
vercel netlify heroku flyctl wrangler supabase flutter dart swift xcodebuild pod adb apt apt-get brew ffmpeg""".split())
# What a failing test says, and what stands in quotes, is about the code and not about the machine.
RESULT = Pattern(r"(?i)\bexpect(?:ed|s)?\b|\bassert|\bto(?:equal|be|match|throw)\b|\breceived\b|^\s*(?:fail\b|not ok\b|[✕✗×✘●])")
QUOTED = Pattern(r"\"[^\"\n]{0,200}\"|'[^'\n]{0,200}'|`[^`\n]{0,200}`")


def recognize(error):
    """The name of the problem, when the environment causes it; else None."""
    lines = [line for line in error[:20_000].split("\n") if not RESULT.search(line)]
    text = QUOTED.sub("''", "\n".join(lines))
    return next((name for name, rx, _ in PROBLEMS if rx.search(text)), None)


def advice(name):
    return next((a for n, _, a in PROBLEMS if n == name), "")


def program_of(command, error=""):
    """The program a failed command is about, from the closed list; None when none of them ran."""
    if not isinstance(command, str):
        return None
    try:
        names = [r.name for r in Reader("/", "/").read(command[:5000]) if r.name in PROGRAMS]
    except (Unreadable, RecursionError):
        return None
    blamed = [n for n in names if re.search(r"(?m)(?:^|[\s:])%s: " % re.escape(n), error[:5000])]
    return (blamed or names or [None])[-1]           # what comes after a failure usually does not run
