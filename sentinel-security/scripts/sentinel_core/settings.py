"""Claude Code's settings files: the lines that connect SENTINEL, whether they are there, and what may change while a session runs.

Claude Code takes over a changed settings file within two seconds, hooks and environment included. So a checkout of
another branch can end the guard of an open session, or start that branch's own hooks in it. The gateway remembers what
the files said when the session started and refuses a change that would do either; it holds from the next session on.

A refused file stays on the disk. Claude Code reads all its settings files again when a change to any of them is let
through, when it writes one itself (after "do not ask again" or /config), and at /clear. For the first case every change
is judged by all the files. The others raise no event, so while such a file would end the guard, calls need a person.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import stat
import sys

from .common import Pattern, SentinelError, clean, digest, is_within
from .places import config_dir
from .programs import LIBRARY_FROM_ENV, RUN_FROM_ENV, SCRIPT_FROM_ENV
from .store import atomic_write

LINE = Pattern(r"""sentinel-security['"]?/scripts/sentinel\.py hook""")       # how a hook of ours is recognized
MAX_BYTES = 500_000
# The settings of an administrator, which nobody else can switch off.
MANAGED = "/Library/Application Support/ClaudeCode/managed-settings.json" if sys.platform == "darwin" else "/etc/claude-code/managed-settings.json"
# Settings besides the hooks that name a program Claude Code starts by itself.
STARTS = ("statusLine", "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper", "fileSuggestion")
# Variables, besides those in programs.py, that make programs load something or that decide which server they talk to.
LOADS = Pattern(r"PATH|SHELL|(?:LD|DYLD|GIT_CONFIG)_\w+|CLAUDE_CODE_SHELL\w*|CLAUDE_ENV_FILE|PYTHON(?:PATH|HOME|USERBASE|WARNINGS)"
                   r"|NODE_(?:OPTIONS|PATH|EXTRA_CA_CERTS|TLS_REJECT_UNAUTHORIZED)|PERL5(?:LIB|OPT)|RUBY(?:LIB|OPT)|\w*JAVA_(?:TOOL_)?OPTIONS"
                   r"|ANTHROPIC_\w*URL|(?:HTTPS?|ALL)_PROXY", re.I)
# Of all of them, those that act before the hook itself runs.
BEFORE_US = Pattern(r"(?:LD|DYLD)_\w+|GCONV_PATH|CLAUDE_CODE_SHELL_PREFIX")
# One value of a wrong kind makes Claude Code drop a whole settings file without a word. So in a project's file that
# connects SENTINEL these may change, as long as the kind is right; other settings wait for the next session.
LISTS = {"permissions.allow", "permissions.ask", "permissions.deny", "permissions.additionalDirectories"}
TEXTS = {"model", "effortLevel", "outputStyle", "language", "theme"}
SWITCHES = {"disableAllHooks", "alwaysThinkingEnabled", "autoCompactEnabled", "autoMemoryEnabled", "fastMode", "includeCoAuthoredBy",
            "respectGitignore", "spinnerTipsEnabled", "verbose"}
# Claude Code drops a whole settings file for one of these with a value of another kind (measured with 2.1.356).
KINDS = {**dict.fromkeys(LISTS, list), **dict.fromkeys(("model", "outputStyle", "language"), str), **dict.fromkeys(SWITCHES, bool),
         **dict.fromkeys(("permissions", "env", "enabledPlugins", "statusLine", "sandbox", "attribution"), dict)}


# --------------------------------------------------------------------------
# The files
# --------------------------------------------------------------------------
def files(project, config=None):
    """The settings files Claude Code reads for a project: the person's own, the project's, the project's local one."""
    own = os.path.join(config or config_dir(), "settings.json")
    return list(dict.fromkeys([own] + [os.path.join(project, ".claude", n) for n in ("settings.json", "settings.local.json")]))


def user_settings(script_dir):
    """The settings.json beside the skills folder that a gateway is installed in, or None. This is the file that connects
    it, also when CLAUDE_CONFIG_DIR has put both somewhere else than ~/.claude."""
    config, _, rest = os.path.realpath(script_dir).rpartition("/skills/")
    return config + "/settings.json" if rest == "sentinel-security/scripts" else None


def shown(path):
    home = os.path.expanduser("~")
    return clean("~" + path[len(home):] if is_within(path, home) else path, 200)


def _not_json(name):
    raise ValueError("%s is not JSON" % name)


def read(path):
    """(text, settings) of one file; ("", {}) when there is none. What cannot be read here may still count for Claude Code:
    it runs the hooks of a file with a broken letter in it, or in UTF-16."""
    try:
        with open(path, encoding="utf-8-sig") as fh:
            text = fh.read(MAX_BYTES + 1)
        if len(text) > MAX_BYTES:
            raise ValueError("it is too large")
        data = json.loads(text, parse_constant=_not_json)
    except FileNotFoundError:
        return "", {}
    except (OSError, ValueError, RecursionError) as exc:
        raise SentinelError("%s cannot be read (%s)" % (shown(path), clean(exc, 120)))
    if not isinstance(data, dict):
        raise SentinelError("%s does not look like Claude Code settings" % shown(path))
    return text, data


def write(path, text, data, mode):
    """Replace a file in one step and keep its ways: permissions, indentation, how it writes letters. `mode` is for a new one."""
    indent = re.search(r"\{[ \t]*\n([ \t]+)\S", text)
    with contextlib.suppress(FileNotFoundError):
        mode = stat.S_IMODE(os.stat(path).st_mode)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    atomic_write(path, json.dumps(data, indent=indent.group(1) if indent else 2, ensure_ascii=bool(text) and text.isascii()) + "\n", mode)


# --------------------------------------------------------------------------
# The hooks in them
# --------------------------------------------------------------------------
def entries(data):
    """(event, entry, hook) for every hook. What has another shape comes whole in place of a hook, so nothing is overlooked."""
    events = data.get("hooks")
    for event, listed in events.items() if isinstance(events, dict) else ():
        for entry in listed if isinstance(listed, list) else [listed]:
            if isinstance(entry, dict) and isinstance(entry.get("hooks"), list):
                yield from ((event, entry, hook) for hook in entry["hooks"])
            else:
                yield event, {}, entry


def is_ours(hook):
    return isinstance(hook, dict) and bool(LINE.search(str(hook.get("command"))))


# Claude Code also asks when the agent wants to end its plan. Hooks that only answer that have no say in calls.
_PLANS = Pattern(r"(?:(?:Enter|Exit)PlanMode|AskUserQuestion)(?:\|(?:(?:Enter|Exit)PlanMode|AskUserQuestion))*")


def answers(project):
    """The settings file with a hook that may answer permission questions before a person sees them, or None."""
    for path in files(project):
        with contextlib.suppress(SentinelError):
            if any(event == "PermissionRequest" and not _PLANS.fullmatch(str(entry.get("matcher") or "")) for event, entry, _ in entries(read(path)[1])):
                return path
    return None


def broken(data, event):
    """Is there an entry under this event that Claude Code cannot read? It then drops all hooks of the event, ours as well."""
    return any(e == event and not (isinstance(hook, dict) and isinstance(hook.get("type"), str) and isinstance(entry.get("matcher", ""), str))
               for e, entry, hook in entries(data))


def _plain(entry, hook):
    """Is this surely something Claude Code can read?"""
    seconds = hook.get("timeout", 1) if isinstance(hook, dict) else 0
    return isinstance(entry.get("matcher", ""), str) and type(seconds) in (int, float) and seconds > 0 and hook.get("type") == "command" \
        and isinstance(hook.get("command"), str) and set(hook) <= {"type", "command", "timeout"}


def take_out(data):
    """Remove SENTINEL's own hooks, and what is empty without them; everybody else's stay, also in the same entry.
    True when there were any."""
    mine = {event for event, entry, hook in entries(data) if entry and is_ours(hook)}
    for event in mine:
        kept = []
        for entry in data["hooks"][event]:
            if isinstance(entry, dict) and isinstance(entry.get("hooks"), list) and any(map(is_ours, entry["hooks"])):
                entry = dict(entry, hooks=[h for h in entry["hooks"] if not is_ours(h)])
                if not entry["hooks"]:
                    continue
            kept.append(entry)
        data["hooks"][event] = kept
        if not kept:
            del data["hooks"][event]
    return bool(mine)


def program(command, project):
    """The sentinel.py that a hook line starts, or None when that cannot be told."""
    try:
        words = shlex.split(command)
    except ValueError:
        return None
    path = next((w for w in words if w.endswith("/scripts/sentinel.py")), "$")
    path = os.path.expandvars(os.path.expanduser(path.replace("${CLAUDE_PROJECT_DIR}", project).replace("$CLAUDE_PROJECT_DIR", project)))
    return None if "$" in path else path


def callers(paths, skill, project):
    """Those of the settings files whose hooks start the program in this skill folder."""
    out = []
    for path in paths:
        with contextlib.suppress(SentinelError):
            started = [program(hook["command"], project) for _, _, hook in entries(read(path)[1]) if is_ours(hook)]
            if any(p and is_within(os.path.realpath(p), os.path.realpath(skill)) for p in started):
                out.append(path)
    return out


def switched_off(found):
    """The file that switches all hooks off, or None. The local one decides if it says anything; otherwise one yes is enough."""
    says = [(path, data["disableAllHooks"]) for path, data in found if isinstance(data.get("disableAllHooks"), bool)]
    local = [s for s in says if s[0].endswith("settings.local.json")]
    return next((path for path, off in local or says if off), None)


def installed(plugin, config=None):
    """Does Claude Code's own list have this plugin? A settings file can also name one that nobody installed here."""
    try:
        return plugin in read(os.path.join(config or config_dir(), "plugins", "installed_plugins.json"))[1].get("plugins", {})
    except (SentinelError, TypeError):
        return True                      # the list has another form: say no more than the settings do


def connection(project, config, script_dir):
    """("off", "missing" or "connected", lines for the person): what the settings files say about SENTINEL in a project.

    They can only prove that it does not run. Claude Code may have been started in another folder or with other
    settings on its command line, so that it runs is shown by its hooks alone."""
    lines, found, plugins, state = [], [], {}, "missing"
    with contextlib.suppress(SentinelError):
        if any(event == "PreToolUse" and is_ours(hook) for event, _, hook in entries(read(MANAGED)[1])):
            return "connected", ["%s calls SENTINEL, and only an administrator can change that." % MANAGED]
    for path in files(project, config):
        try:
            found.append((path, read(path)[1]))
        except SentinelError as exc:
            lines.append("%s. Claude Code ignores a file with a mistake in it, and all that it says." % exc)
    off = switched_off(found)
    if off:
        return "off", lines + ["%s switches all hooks off (disableAllHooks), and SENTINEL is one of them." % shown(off)]
    for path, data in found:
        named = data.get("enabledPlugins")
        plugins.update({n: (on, path) for n, on in named.items() if n.startswith("sentinel@")} if isinstance(named, dict) else {})
        ours = dict.fromkeys(hook["command"] for event, entry, hook in entries(data)
                             if event == "PreToolUse" and is_ours(hook) and entry.get("matcher", "") in ("", "*", ".*"))
        if ours and broken(data, "PreToolUse"):
            lines.append("%s has an entry under PreToolUse that Claude Code cannot read, so it ignores SENTINEL's there too." % shown(path))
            ours = ()
        misfit = next((name for name, value in _pieces(data) if name in KINDS and not isinstance(value, KINDS[name])), None)
        if ours and misfit:
            state = "off" if state == "missing" else state
            lines.append("%s has a value of a wrong kind for %s, and Claude Code ignores the whole file because of it, SENTINEL's lines included."
                         % (shown(path), misfit))
            ours = ()
        for command in ours:
            state, started = "connected", program(command, project)
            words = shlex.split(command) if started else []
            python = words[words.index("-I") - 1] if "-I" in words else ""
            gone = started if started and not os.path.exists(started) else python if python.startswith("/") and not os.path.exists(python) else ""
            lines.append("%s calls %s%s" % (shown(path), shown(started or "SENTINEL"), "." if not gone else
                                            ", but %s is not there: no call runs until you run init again." % shown(gone)))
    for path, data in found[1:] if state == "connected" else ():
        env = data.get("env") if isinstance(data.get("env"), dict) else {}
        lines += ["%s sets %s, which acts before SENTINEL does and can keep it from running." % (shown(path), clean(name, 40)) for name in env if BEFORE_US.fullmatch(name)]
    for name, (on, path) in sorted(plugins.items()):               # of several files the last one decides
        there = installed(name, config)
        lines.append("%s switches the plugin %s %s%s." % (shown(path), clean(name, 60), "on" if on else "off", "" if there or not on else
                                                          ", but it is not installed on this machine"))
        state = ("connected" if there else state) if on else "off" if state == "missing" else state
    if state == "missing":
        lines.append("No settings file makes Claude Code ask SENTINEL before every call here. Connect it with: python3 %s init --user"
                     % shown(os.path.join(script_dir, "sentinel.py")))
    return state, lines


# --------------------------------------------------------------------------
# Changes while a session runs
# --------------------------------------------------------------------------
def snapshot(paths):
    """What matters in these files, to be kept for the session. Values become digests, because settings hold tokens too."""
    out, found = {"off": None, "files": {}}, []
    for path in paths:
        try:
            data, unread = read(path)[1], None
        except SentinelError:
            data, unread = {}, _version(path)
        found.append((path, data))
        listed = list(entries(data))
        ours = {id(entry): [event, entry] for event, entry, hook in listed if is_ours(hook)}
        beside = {event for event, _ in ours.values()}
        env = data.get("env") if isinstance(data.get("env"), dict) else {}
        out["files"][path] = {
            "unread": unread,
            "ours": [digest(entry) for entry in ours.values()],
            "runs": [digest([event, entry.get("matcher"), hook]) for event, entry, hook in listed]
            + [digest([name, data[name]]) for name in STARTS if name in data],
            "odd": [digest([event, entry.get("matcher"), hook]) for event, entry, hook in listed if event in beside and not _plain(entry, hook)],
            "env": ["%s=%s" % (name, digest(value)) for name, value in env.items()
                    if LOADS.fullmatch(name) or name in RUN_FROM_ENV or name in SCRIPT_FROM_ENV or name in LIBRARY_FROM_ENV],
            "rest": ["%s=%s" % (name, digest(value)) for name, value in _pieces(data) if not _fits(name, value)]}
    out["off"] = switched_off(found)
    return out


def _version(path):
    """Tells whether a file that cannot be read has changed."""
    try:
        return str(os.stat(path).st_ctime_ns)
    except OSError as exc:
        return type(exc).__name__


def _pieces(data):
    """The settings besides hooks and variables, those in groups one by one."""
    for key, value in data.items():
        if key in ("permissions", "enabledPlugins") and isinstance(value, dict):
            yield from (("%s.%s" % (key, k), v) for k, v in value.items())
        elif key != "hooks" and not (key == "env" and isinstance(value, dict)):
            yield key, value


def _fits(name, value):
    """Is this a setting that may change, with a value of the right kind?"""
    if name in LISTS:
        return isinstance(value, list) and all(isinstance(v, str) for v in value)
    return name in TEXTS and isinstance(value, str) or (name in SWITCHES or name.startswith("enabledPlugins.")) and isinstance(value, bool)


def against(before, path=None):
    """(why this session must not take over the settings on the disk, would they end its guard?), or (None, False).
    `path` is the file that changed; Claude Code may name one that was not known at the start."""
    old, nothing = before["files"], {"unread": None, "ours": [], "rest": []}
    now, own = snapshot(list(dict.fromkeys([*old, *([path] if path else [])]))), os.path.join(config_dir(), "settings.json")
    known = {key: {mark for f in old.values() for mark in f[key]} for key in ("runs", "odd", "env")}
    found = [("%s switches all hooks off, and SENTINEL is one of them" % shown(now["off"]), True)] if now["off"] and not before["off"] else []
    for path, new in now["files"].items():
        name, was = shown(path), old.get(path, nothing)
        if new["unread"] not in (None, was["unread"]):
            found.append(("SENTINEL cannot read %s and does not know what Claude Code would take from it" % name, bool(was["ours"])))
        elif any(line not in new["ours"] for line in was["ours"]):
            found.append(("%s no longer has SENTINEL's lines as they were" % name, True))
        elif set(new["odd"]) - known["odd"]:
            found.append(("%s has a new entry beside SENTINEL's that Claude Code may not be able to read, and it would then drop both" % name, True))
        elif set(new["runs"]) - known["runs"]:
            found.append(("%s brings programs that Claude Code would start by itself, such as hooks" % name, False))
        for variable in _names(new["env"], known["env"]):
            found.append(("%s sets %s, which decides what programs load or whom they talk to" % (name, variable),
                          bool(BEFORE_US.fullmatch(variable))))
        for setting in _names(new["rest"], was["rest"]) if was["ours"] and path != own else ():
            found.append(("%s has a new value for %s, and one of a wrong kind makes Claude Code drop the whole file, SENTINEL's lines included"
                          % (name, setting), setting in LISTS | TEXTS | SWITCHES))
    return next((f for f in found if f[1]), found[0] if found else (None, False))


def _names(marks, known):
    """The names, out of NAME=DIGEST, of what was not there before."""
    return [clean(mark.rpartition("=")[0], 40) for mark in marks if mark not in known]


def refuse(before, path, source):
    """Why an open session must not take over a changed settings file, or None. `before` is the snapshot from its start.
    All files count, not only the one that changed: whatever lies there is read again when this one is let through."""
    if source in ("skills", "policy_settings"):          # no settings, and settings that nobody may refuse
        return None
    if not before:
        return "SENTINEL does not know what the settings were when this session started"
    return against(before, path)[0]


def on_config_change(payload, before):
    """(the answer to a ConfigChange event or None, a sentence for the person or None). Claude Code shows the person
    nothing of the answer, so the sentence has to reach them with the next event."""
    why = refuse(before, payload.get("file_path"), payload.get("source"))
    if not why:
        return None, None
    return {"decision": "block", "reason": "SENTINEL keeps this session on the settings it started with: %s." % why}, \
        "SENTINEL keeps this session on the Claude Code settings it started with, because %s. If you want the change, start a new " \
        "session. If you do not, bring the file back." % why


def about_to_end(before):
    """(why, what to do) while settings lie on the disk that would end the guard as soon as Claude Code reads them again; or None."""
    why, ends = against(before) if before else (None, False)
    return ("%s. Claude Code reads it again at /clear and when it saves a setting, and from then on nothing would be checked" % why,
            "Bring the file back as it was, or start a new session.") if ends else None
