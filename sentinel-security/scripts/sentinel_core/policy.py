"""The rules a person wrote, loaded strictly.

Where things live
  ~/.sentinel/              yours, on this machine
  <project>/.sentinel/      this project's, meant to be committed

A repository is untrusted input: it must not be able to switch its own guard
off. So a project's policy.toml is obeyed in full only when the gateway itself
is installed inside that project, or when a person trusted it from outside
(`sentinel.py trust`). Otherwise it can only add restrictions, and its notes and
allowances are ignored. Environment variables configure nothing here: Claude
Code hands the ones in a project's settings to every hook.

What the files say is not yet what counts: see floor for changes that wait.
"""
from __future__ import annotations

import copy
import os
import re
import tomllib

from .common import Pattern, SentinelError, clean, digest, is_within, parse_days, read_file

DEFAULTS = {
    "gateway": {"mode": "enforce"},
    "network": {
        # Hosts the agent may SEND data to without asking. Reading a page from
        # elsewhere is not affected.
        "allow": ["github.com", "api.github.com", "uploads.github.com", "gitlab.com", "bitbucket.org",
                  "registry.npmjs.org", "registry.yarnpkg.com", "jsr.io", "deno.land", "pypi.org", "files.pythonhosted.org",
                  "crates.io", "static.crates.io", "index.crates.io", "proxy.golang.org", "sum.golang.org",
                  "rubygems.org", "download.pytorch.org"],
        "block": [],
        "unlisted": "ask",
    },
    "paths": {"allow_write": [], "secret": [], "not_secret": []},
    "commands": {
        "privilege_escalation": "deny",
        "ask": [
            "git push --force", "git push -f", "git push --force-with-lease", "git push --delete", "git push -d",
            "git push --mirror", "git push +*", "git push :*", "git reset --hard", "git clean", "git branch -D",
            "git filter-branch", "git filter-repo", "git reflog expire", "git stash drop", "git stash clear",
            "git update-ref -d",
            "terraform destroy", "terraform apply -auto-approve", "tofu destroy", "tofu apply -auto-approve", "pulumi destroy", "pulumi up --yes",
            "pulumi up -y", "cdk destroy", "kubectl delete", "helm uninstall", "helm delete",
            "docker system prune", "docker volume rm", "docker volume prune", "docker push", "docker compose down -v", "docker compose down --volumes",
            "docker-compose down -v", "docker-compose down --volumes",
            "prisma migrate reset", "prisma db push --force-reset", "rails db:drop", "rails db:reset", "php artisan migrate:fresh",
            "php artisan db:wipe", "supabase db reset", "heroku apps:destroy", "heroku pg:reset", "fly apps destroy", "flyctl apps destroy",
            "netlify sites:delete", "firebase firestore:delete", "wrangler delete",
            "aws * delete-*", "aws * terminate-*", "aws s3 rm", "aws s3 rb", "aws s3 cp", "aws s3 mv", "aws s3 sync",
            "gcloud * delete", "gcloud storage rm", "gcloud storage cp", "gcloud storage mv", "gcloud storage rsync", "az * delete",
            "az storage blob upload", "az storage blob upload-batch", "az storage blob sync", "azcopy",
            "gsutil cp", "gsutil mv", "gsutil rm", "gsutil rsync", "s3cmd put", "s3cmd del", "s3cmd sync", "rclone",
            "gh repo delete", "gh repo archive", "gh release create", "gh release delete", "gh gist create", "gh api DELETE", "gh api -XDELETE",
            "gh api --method=DELETE",
            "croc send", "wormhole send", "magic-wormhole send", "tailscale file", "vercel rm", "vercel remove",
            "npm publish", "npm unpublish", "pnpm publish", "yarn publish", "yarn npm publish", "twine upload", "uv publish",
            "poetry publish", "cargo publish", "gem push", "gem yank",
        ],
        "deny": [],
    },
    "mcp": {"allow": [], "ask": [], "deny": []},
    "limits": {"repeat_failures": 3, "repeat_calls": 25},
    "learning": {"mode": "auto", "rule_ttl": "30d", "max_ttl": "180d", "max_rules": 200, "max_new_per_day": 10},
}
CHOICES = {                                          # the strictest first
    ("gateway", "mode"): ("enforce", "observe"),
    ("network", "unlisted"): ("deny", "ask"),
    ("commands", "privilege_escalation"): ("deny", "ask"),
    ("learning", "mode"): ("auto", "propose", "off"),
}
PERMITS = {("network", "allow"), ("paths", "allow_write"), ("paths", "not_secret"), ("mcp", "allow")}      # the other lists restrict
MAX_FILE, MAX_LIST = 1_000_000, 2000                 # of your own files; a stranger's may hold less
STRANGER_FILE, STRANGER_LIST = 200_000, 300
HOST_PATTERN = Pattern(r"^(\*\.)?[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*$|^[0-9a-f:]+$")


def _check(section, key, value, most=MAX_LIST):
    """One policy value, validated. A misspelled or odd rule must be loud, never skipped. What is
    said about it names the setting and never repeats the value: a branch may have written that."""
    default = DEFAULTS[section][key]
    name = "[%s].%s" % (section, key)
    if (section, key) in CHOICES:
        if value not in CHOICES[(section, key)]:
            raise SentinelError("%s must be one of: %s" % (name, ", ".join(CHOICES[(section, key)])))
    elif isinstance(default, list):
        if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
            raise SentinelError("%s must be a list of non-empty strings" % name)
        if len(value) > most or any(len(v) > 1000 for v in value):
            raise SentinelError("%s is longer than SENTINEL can check at every call" % name)
        if section == "network":
            value = [v.strip().lower().rstrip(".") for v in value]
            for n, v in enumerate(value, 1):
                if not HOST_PATTERN.match(v):
                    raise SentinelError('%s: entry %d is not a host name ("example.com" or "*.example.com")' % (name, n))
    elif isinstance(default, int):
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise SentinelError("%s must be a whole number above zero" % name)
    else:
        try:
            parse_days(value)
        except SentinelError:
            raise SentinelError("%s must be a duration such as 12h or 30d" % name)
    return value


def read_policy(path, stranger=False):
    """Parse and validate one policy.toml into {section: {key: value}}; {} when there is none."""
    try:
        data = tomllib.loads(read_file(path, STRANGER_FILE if stranger else MAX_FILE, follow=not stranger).decode("utf-8"))
    except (FileNotFoundError, NotADirectoryError):
        return {}
    except OSError as exc:
        raise SentinelError("it cannot be read (%s)" % (exc.strerror or type(exc).__name__))
    except (ValueError, RecursionError) as exc:
        at = re.search(r"\(at (line \d+, column \d+|end of document)\)", str(exc))
        raise SentinelError("it is not valid TOML" + (" (%s)" % at.group(1) if at else ""))
    out = {}
    for section, values in data.items():
        if section not in DEFAULTS:
            raise SentinelError("unknown section [%s]" % _name(section))
        if not isinstance(values, dict):
            raise SentinelError("[%s] must be a table" % section)
        for key, value in values.items():
            if key not in DEFAULTS[section]:
                raise SentinelError("unknown setting [%s].%s" % (section, _name(key)))
            out.setdefault(section, {})[key] = _check(section, key, value, STRANGER_LIST if stranger else MAX_LIST)
    return out


def _name(key):
    return key if re.fullmatch(r"[\w-]{1,30}", key, re.A) else "…"


def tighten(base, extra):
    """Merge an untrusted file: it may add restrictions, never remove one."""
    for section, values in extra.items():
        for key, value in values.items():
            if isinstance(value, list) and (section, key) not in PERMITS or (section, key) in CHOICES and section != "learning":
                base[section][key] = stricter(section, key, base[section][key], value)


def stricter(section, key, a, b):
    """The stricter of two values of one setting; `a` when they are equally strict."""
    if (section, key) in CHOICES:
        return min(a, b, key=CHOICES[(section, key)].index)
    if isinstance(a, list):
        return [v for v in a if v in b] if (section, key) in PERMITS else a + [v for v in b if v not in a]
    if section == "limits":
        return min(a, b)
    return max(a, b, key=parse_days) if isinstance(a, str) else max(a, b)      # more is learned, and it lasts longer


def project_of(folder, user_home):
    """The nearest folder around this one that holds a .sentinel or a .git; never the home folder."""
    here = at = os.path.realpath(folder)
    while at != os.path.dirname(at):
        if at != user_home and (os.path.lexists(os.path.join(at, ".sentinel")) or os.path.exists(os.path.join(at, ".git"))):
            return at
        at = os.path.dirname(at)
    return here


class Policy:
    """The rules that count, and where their files are.

    `project` is the folder the agent works in, and the border for what it writes.
    `root` is the project around it: its .sentinel/ counts, wherever in it the agent was started."""

    def __init__(self, project, script_dir, home=None, trusted=None):
        """`trusted`: look at the project as if a person had decided that already."""
        self.user_home = os.path.realpath(home or os.path.expanduser("~"))
        self.home = os.path.join(self.user_home, ".sentinel")
        self.project = os.path.realpath(project)
        self.script_dir = os.path.realpath(script_dir)
        self.root = self._root()
        self.warnings, self.sources = [], []         # what to tell the user; which files were read
        self.broken = ""                             # why a file of yours cannot be obeyed; then only reading works
        self.waits, self.accepted = [], {}           # see settle

        folder = os.path.join(self.root, ".sentinel")
        at_home = os.path.realpath(folder) == self.home          # a project that is the home folder has only one: yours
        self.trusted = not at_home and (self._trusts(self.root) if trusted is None else trusted)
        self.state = folder if self.trusted else self.home
        # Notes, problems and allowances belong to one project. Your own file holds those of many; a
        # project's file travels between machines, so no path is in it.
        self.scope = "project" if self.trusted else digest(self.root, 8)
        # Restrictions that ship with an untrusted repository still apply.
        self.foreign = folder if not at_home and not self.trusted and os.path.isdir(folder) and not os.path.islink(folder) else None

        self.yours = self._sets(os.path.join(self.home, "policy.toml"))
        project_sets = {}
        if self.trusted:
            if os.path.islink(folder):
                self.broken = "%s is a link, and what counts would lie somewhere else" % folder
            else:
                project_sets = self._sets(os.path.join(folder, "policy.toml"))
        self.says = merged(merged(DEFAULTS, self.yours), project_sets)       # what your files say
        self.extra = {}
        if self.foreign:
            path = os.path.join(self.foreign, "policy.toml")
            try:
                self.extra = read_policy(path, stranger=True)
                if self.extra:
                    self.sources.append(path + " (restrictions only)")
            except SentinelError as exc:
                self.warnings.append("the project's own policy.toml is ignored: %s" % exc)
        self.settle(None)

    def _root(self):
        inside = self.script_dir
        for _ in range(4):                           # <root>/.claude/skills/sentinel-security/scripts
            inside = os.path.dirname(inside)
        if inside != self.user_home and is_within(self.project, inside) and \
                self.script_dir == os.path.join(inside, ".claude", "skills", "sentinel-security", "scripts"):
            return inside
        # A new .git in a part of a trusted project does not take that part out of it; a .sentinel of its own does.
        at, trusted = self.project, self._trusted()
        while at not in trusted and at != os.path.dirname(at) and not os.path.lexists(os.path.join(at, ".sentinel")):
            at = os.path.dirname(at)
        return at if at in trusted else project_of(self.project, self.user_home)

    def _sets(self, path):
        """What one of your files sets. A broken one is no reason to stop checking: the defaults hold until it is repaired."""
        try:
            got = read_policy(path)
        except SentinelError as exc:
            self.broken = self.broken or "%s: %s" % (path, exc)
            return {}
        if os.path.exists(path):
            self.sources.append(path)
        return got

    def settle(self, accepted):
        """Decide what counts: what the files say, except where that is looser than what was
        accepted before ({section: {key: value}}; None accepts it all). Those settings are in
        `waits` afterwards, and `accepted` holds what to remember for the next time."""
        self.data, self.waits = loosened(self.says, None if accepted is None else merged(DEFAULTS, accepted))
        self.accepted = {}
        for section, values in self.data.items():
            for key, value in values.items():
                if not _same(value, DEFAULTS[section][key]):
                    self.accepted.setdefault(section, {})[key] = copy.copy(value)
        tighten(self.data, self.extra)
        for section, values in self.data.items():
            for key, value in values.items():
                setattr(self, "%s_%s" % (section, key), value)
        self.rule_ttl = parse_days(self.learning_rule_ttl)
        self.max_ttl = max(parse_days(self.learning_max_ttl), self.rule_ttl)

    def brings(self):
        """What the project's own policy.toml loosens, compared with yours."""
        return loosened(self.says, merged(DEFAULTS, self.yours))[1]

    def _trusts(self, project):
        return is_within(self.script_dir, project) or project in self._trusted()

    def _trusted(self):
        """The projects that a person of this machine trusted with `sentinel.py trust`."""
        try:
            return read_file(os.path.join(self.home, "trusted"), MAX_FILE).decode("utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            return []


def merged(base, sets):
    """A copy of base with what `sets` says; what is unknown or invalid there is left out (it may be from another version)."""
    out = copy.deepcopy(base)
    for section, values in sets.items():
        for key, value in values.items() if isinstance(values, dict) else ():
            if key in out.get(section, {}):
                try:
                    out[section][key] = copy.copy(_check(section, key, value))
                except SentinelError:
                    continue
    return out


def loosened(now, before):
    """(the stricter of the two for every setting, [(section, key, now, before) where `now` is looser])."""
    data, waits = copy.deepcopy(now), []
    for section, values in now.items() if before is not None else ():
        for key, value in values.items():
            data[section][key] = stricter(section, key, value, before[section][key])
            if not _same(data[section][key], value):
                waits.append((section, key, value, before[section][key]))
    return data, waits


def _same(a, b):
    return sorted(a) == sorted(b) if isinstance(a, list) else a == b


def difference(section, key, now, before):
    """One entry of `waits` in words, for people."""
    name = "[%s].%s" % (section, key)
    if not isinstance(now, list):
        return "%s is %s instead of %s%s" % (name, now, before, ", so SENTINEL blocks nothing and asks nothing any more" if now == "observe" else "")
    more = [v for v in now if v not in before] if (section, key) in PERMITS else [v for v in before if v not in now]
    return "%s %s %s" % (name, "also has" if (section, key) in PERMITS else "no longer has", ", ".join(clean(v, 400) for v in more))


def match_host(host, patterns):
    """Exact host, or *.suffix for its subdomains."""
    return any(host.endswith(p[1:]) if p.startswith("*.") else host == p for p in patterns)
