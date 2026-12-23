"""A git repository, read as text: which address a push would use, and which files `git add` would take in.

No git command is run for this, because a repository can configure which programs git starts.
"""
from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import time

from . import places
from .common import read_bytes, read_text

SECONDS = 0.2                # for one walk through a working copy
# Not looked into: other people's code, which has keys for its tests.
SKIP = {".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "venv", ".venv", "pods"}


def find(folder, home=None):
    """The repository that a folder is in. None: there is none. False: there is one, but where it keeps its settings cannot be read."""
    while True:
        git = os.path.join(folder, ".git")
        if os.path.isfile(git):              # in a worktree or a submodule, this file says where the rest is
            m = re.match(r"gitdir:[ \t]*(.+)", read_text(git))
            return bool(m) and open_at(os.path.normpath(os.path.join(folder, m.group(1).strip())), folder, home)
        if any(os.path.exists(os.path.join(git, name)) for name in ("config", "HEAD")):
            return open_at(git, folder, home)
        if os.path.isfile(os.path.join(folder, "HEAD")) and os.path.isdir(os.path.join(folder, "objects")):
            return open_at(folder, folder, home)                   # bare, or the .git folder itself
        if folder == os.path.dirname(folder):
            return None
        folder = os.path.dirname(folder)


def open_at(own, top, home=None):
    repo = Repository(home, own, top) if os.path.isdir(own) else None
    config = repo and os.path.join(repo.shared, "config")
    return repo if repo and (os.access(config, os.R_OK) or not os.path.exists(config)) else False


class Repository:
    """`own` is the .git folder of this working copy, with its HEAD and its index. A worktree shares the settings of the main
    copy (`shared`), its remotes included. Without a folder, only what the user set up for every repository counts."""

    def __init__(self, home=None, own=None, top=None):
        self.home, self.own, self.top, self.settings = home, own, top, {}
        self.shared = os.path.normpath(os.path.join(own, read_text(os.path.join(own, "commondir")).strip())) if own else None
        for path in ([home + "/.config/git/config", home + "/.gitconfig"] if home else []) + (
                [self.shared + "/config", own + "/config.worktree"] if own else []):
            self.read(path)

    def read(self, path, depth=0):
        """One of git's settings files. `[remote "origin"]` and `url = X` become remote.origin.url; a name may have several values."""
        section = ""
        for line in read_text(path, 300_000).replace("\\\n", "").splitlines():
            m = re.match(r'\s*\[\s*([\w.-]+)(?:\s+"([^"]*)")?\s*\]', line)
            if m:
                section, line = m.group(1).lower() + ("." + m.group(2) if m.group(2) is not None else ""), line[m.end():]
            m = re.match(r"\s*([A-Za-z][\w-]*)\s*(?:=(.*))?$", line)
            if m:
                # Quotes are taken off; outside them, # and ; start a comment.
                parts = re.findall(r'"([^"]*)"|([^"#;]+)|([#;].*)', m.group(2) or "")
                value = "".join(quoted + plain for quoted, plain, _ in parts).strip()
                self.settings.setdefault("%s.%s" % (section, m.group(1).lower()), []).append(value)
                if section == "include" and m.group(1).lower() == "path" and depth < 3:
                    self.read(os.path.join(os.path.dirname(path), re.sub("^~", lambda _: self.home or "~", value)), depth + 1)

    # -- where it talks to -------------------------------------------------
    def remotes(self):
        return list(dict.fromkeys(m.group(1) for m in (re.fullmatch(r"remote\.(.+)\.(?:push)?url", k) for k in self.settings) if m))

    def default_remote(self, push):
        """The remote of a command that names none."""
        branch = "branch.%s." % read_text(os.path.join(self.own, "HEAD")).partition("ref: refs/heads/")[2].strip()
        for key in [branch + "pushremote", "remote.pushdefault", branch + "remote"][0 if push else 2:]:
            if self.settings.get(key):
                return self.settings[key][-1]
        return self.remotes()[0] if len(self.remotes()) == 1 else "origin"

    def addresses(self, name, push):
        """Where git goes for this remote, or for an address in its place. A push can have several destinations."""
        only_push = push and self.settings.get("remote.%s.pushurl" % name) or []
        urls = only_push or self.settings.get("remote.%s.url" % name) or ([name] if re.search(r"[:/]", name) else [])
        return [self.rewritten(u, push and not only_push) for u in (urls if push else urls[:1])]

    def rewritten(self, url, push):
        """url.<base>.insteadOf puts <base> in the place of how an address begins. The longest beginning wins."""
        for kind in (".pushinsteadof", ".insteadof") if push else (".insteadof",):
            fits = [(old, key[4:-len(kind)]) for key, olds in self.settings.items() if key.startswith("url.") and key.endswith(kind)
                    for old in olds if old and url.startswith(old)]
            if fits:
                old, base = max(fits, key=lambda x: len(x[0]))
                return base + url[len(old):]
        return url

    # -- what is in it -----------------------------------------------------
    def knows(self, path):
        """The hash of what was added under this name last, or None. In the index, the name stands after it."""
        index = read_bytes(os.path.join(self.own, "index"), 30_000_000) or b""
        name = os.fsencode(os.path.relpath(path, self.top))
        at = index.find(name + b"\0")
        while at > 21:
            if int.from_bytes(index[at - 2:at], "big") & 0xfff == min(len(name), 0xfff):
                return index[at - 22:at - 2]
            at = index.find(name + b"\0", at + 1)
        return None

    def has(self, path):
        """Is this file in the repository already, just as it is now?"""
        added, data = self.knows(path), read_bytes(path, 5_000_000)
        # Not a signature: git names contents by this hash in its own index.
        # nosemgrep: insecure-hash-algorithm-sha1
        return bool(added) and data is not None and added == hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).digest()


# --------------------------------------------------------------------------
# What `git add` takes in
# --------------------------------------------------------------------------
def loose_secrets(starts, top, repo, policy, forced=False, left_out=()):
    """Files with secrets below these folders that are neither ignored (unless `forced`) nor in the repository as they are now.
    `left_out`: (folder, pattern) that the command itself leaves out."""
    until = time.monotonic() + SECONDS
    own = [rule(line, folder) for folder, line in left_out]
    shared = []
    if repo and not forced:
        listed = (repo.settings.get("core.excludesfile") or ["~/.config/git/ignore"])[-1]
        shared = rules(os.path.join(policy.user_home, re.sub(r"^~/", "", listed)), top) + rules(os.path.join(repo.shared, "info/exclude"), top)
    known = {}                                   # for each folder: the lines that count there; None when git leaves the whole folder out
    queue = list(dict.fromkeys(starts))
    for folder in queue:                         # it grows while it is read: the folders near the top come first
        for f in reversed([folder, *above(folder, top)]):
            if f not in known and time.monotonic() < until:
                lines = known.get(os.path.dirname(f), shared) if f != top else shared
                known[f] = None if lines is None or f != top and leaves_out(f, True, lines + own) else lines + (
                    [] if forced else rules(os.path.join(f, ".gitignore"), f))
        try:
            entries = sorted(os.scandir(folder), key=lambda e: e.name) if known.get(folder) is not None else []
        except OSError:
            continue
        for e in entries:
            if time.monotonic() > until:
                return
            if e.is_symlink():                   # git keeps the link, not what is behind it
                continue
            if e.is_dir():
                if e.name.lower() not in SKIP and not os.path.exists(e.path + "/.git"):
                    queue.append(e.path)
            elif places.kind_of(e.path, policy) and e.is_file() and not leaves_out(e.path, False, known[folder] + own) and not (
                    repo and repo.has(e.path)):
                yield e.path


def above(folder, top):
    """The folders between this one and the top of the repository, which comes last."""
    while folder != top and len(folder) > len(top):
        folder = os.path.dirname(folder)
        yield folder


def rules(path, folder):
    """The lines of one ignore file, which speak about this folder and what is below it."""
    lines = [line.rstrip() for line in read_text(path, 100_000).splitlines()]
    return [rule(line, folder) for line in lines if line.strip("/") and not line.startswith("#")]


def rule(line, folder):
    """One line as (folder, the pattern name by name, whether it fits at any depth, only folders, whether it takes something back in)."""
    back = line.startswith("!")
    line = re.sub(r"\\(.)", lambda m: "[%s]" % m.group(1) if m.group(1) in "*?[" else m.group(1), line[back:])
    names = line.strip("/").split("/")
    return folder, names + ["*"] * (names[-1] == "**"), "/" not in line.rstrip("/"), line.endswith("/"), back


def leaves_out(path, is_folder, ignored):
    """The last line that fits decides."""
    name = os.path.basename(path)
    for folder, names, anywhere, only_folders, back in reversed(ignored):
        if (is_folder or not only_folders) and (
                fnmatch.fnmatchcase(name, names[0]) if anywhere else fits(names, path[len(folder.rstrip("/")) + 1:].split("/"))):
            return not back
    return False


def fits(pattern, path):
    """Name by name; ** stands for any number of folders. `at` holds how far into the pattern each way of reading it has come."""
    def onward(at):
        for k in sorted(at):
            while k < len(pattern) and pattern[k] == "**":
                k += 1
                at.add(k)
        return at
    at = onward({0})
    for name in path:
        at = onward({k if pattern[k] == "**" else k + 1 for k in at if k < len(pattern) and (
            pattern[k] == "**" or fnmatch.fnmatchcase(name, pattern[k]))})
    return len(pattern) in at
