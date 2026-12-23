"""What the project itself uses: its packages, its remotes, the hosts its files name.

Asked for only when something looks like an attack, so that a lesson never blocks
what the owner of the project needs. The project's files are read as text; nothing
in them is run, and no git command either, because a repository can configure those.
"""
from __future__ import annotations

import os
import re
import time

from . import detect, repository
from .common import Pattern, read_text
from .places import SKIP, both_forms, what

MANIFESTS = {"package.json", "requirements.txt", "requirements-dev.txt", "pyproject.toml", "pipfile", "setup.cfg", "setup.py", "cargo.toml", "go.mod",
             "gemfile", "composer.json", "environment.yml", "deno.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock",
             "cargo.lock", "go.sum", "gemfile.lock", "composer.lock", "pipfile.lock"}
# A package with its version, as package.json and composer.json name it; at the start of a line, as the others do; and in a Gemfile.
DEPENDS = Pattern(r"""\"(@?\w[\w./-]{0,100})\"\s*:\s*\"(?:[\^~<>=v ]{0,3}\d|\*|latest|next|workspace:|npm:|git|https?:|file:)"""
                     r"""|^[ \t]*(?:-[ \t]+|require[ \t]+)?[\"']?(@?\w[\w./-]{0,100})[\"']?[ \t]*(?:\[[^\]\n]{0,80}\][ \t]*)?"""
                     r"""(?:[=<>!~]=|[<>@;#]|=[ \t]*[\"'{]|v\d|[\"']?,?[ \t]*$)"""
                     r"""|\bgem[ \t]+[\"']([\w.-]{1,100})""", re.M)
# What a Dockerfile, a compose file or a workflow fetches by its name: `FROM x`, `image: x`, `uses: x`.
FETCHED = Pattern(r"^[ \t]*(?:-[ \t]*)?(?:from(?:[ \t]+--platform=\S{1,40})?[ \t]|(?:image|uses):)[ \t]*[\"']?([\w][\w./-]{0,150})", re.M | re.I)
FETCHES = Pattern(r"(?:^|/)(?:[^/]*(?:docker|container)file[^/]*|[^/]*compose[^/]*\.ya?ml|\.gitlab-ci\.yml|\.github/(?:workflows|actions)/.*\.ya?ml)$", re.I)
LISTS = Pattern(r"(?:dependencies|requires|packages)[\w.-]{0,40}[\"']?[ \t]*[=:][ \t]*\[((?:[^\[\]]|\[[^\[\]\n]{0,80}\]){0,20000})\]")     # dependencies = ["a>=1", "b"]
SECONDS = 0.8                # for one question about the whole project
MAX_FILES = 6000


def files(project, deadline):
    """The project's own files, the ones near the top first."""
    folders, seen = [project], 0
    while folders and seen < MAX_FILES and time.monotonic() < deadline:
        folder = folders.pop(0)
        try:
            entries = sorted(os.scandir(folder), key=lambda e: e.name)
        except OSError:
            continue
        for e in entries:
            kind = what(e)
            if kind == "folder" and e.name.lower() not in SKIP:
                folders.append(e.path)
            elif kind == "file":
                seen += 1
                yield e.path


def lists(path):
    """Does this file say what is to be fetched by its name?"""
    return os.path.basename(path).lower() in MANIFESTS or FETCHES.search(path) is not None


def in_use(keys, project, skip=(), below=False):
    """Which of these hosts, pages and packages the project's own files name: {"host:…", "link:…", "package:…"}, with the names below a host.
    `below`: only those. `skip`: files and folders that are no proof, because the agent or somebody outside wrote them just now. What a text names that
    gives an agent orders is no proof either."""
    shapes = {"host": r"(?<![\w.-])(?:[\w-]{1,63}\.){%s}" % ("1,5" if below else "0,5") + r"%s(?![\w-]|\.\w)", "link": "%s",
              "email": r"(?<![\w.+-])%s(?![\w-]|\.\w)", "package": r"(?<![\w@/.-])%s(?![\w/-]|\.\w)"}
    left = {k: (k.partition(":")[2], re.compile(shapes[k.partition(":")[0]] % re.escape(k.partition(":")[2]))) for k in keys}
    found, all_files, folders = set(), any(not k.startswith("package:") for k in left), tuple(p + "/" for p in skip)
    for path in files(both_forms(project)[-1], time.monotonic() + SECONDS):
        listed = lists(path)
        if path in skip or path.startswith(folders) or not left or not (all_files or listed):
            continue
        text = read_text(path, 3_000_000 if listed else 400_000)
        low, here = text.lower(), set()
        for key, (value, rx) in left.items():
            if key.startswith("package:"):
                found.update([key] if listed and value in low and rx.search(low) else [])
            elif not key.startswith("link:") and value in low:
                here.update(key.partition(":")[0] + ":" + m.group(0) for m in rx.finditer(low))
        if any(k.startswith("link:") and value.partition("/")[2] in low for k, (value, _) in left.items()):
            here |= left.keys() & detect.pages(text).keys()
        if here - found and not any(x.hostile for x in detect.scan(detect.reveal(text[:400_000]))):
            found |= here
        left = {k: v for k, v in left.items() if k not in found}
    return found


def packages_in(text):
    """The packages, images and actions that a file of the kind `lists` names."""
    found = {name for names in DEPENDS.findall(text) for name in names if name} | set(FETCHED.findall(text))
    for block in LISTS.findall(text):
        found.update(re.findall(r"[\"'](@?\w[\w./-]{0,100})", block))
    return {detect.normal_package(name) for name in found}


def packages_of(folder, skip=()):
    """What an install without a name brings: the packages that the manifests in this folder, and below it, name."""
    folders = tuple(p + "/" for p in skip)
    return {p for path in files(both_forms(folder)[-1], time.monotonic() + SECONDS) if path not in skip and not path.startswith(folders) and lists(path)
            and not re.search(r"lock|\.sum$", os.path.basename(path).lower()) for p in packages_in(read_text(path))}


def own_addresses(project):
    """host/owner/repository of the project's own git remotes."""
    repo = repository.find(project)
    urls = [u for name in repo.remotes() for push in (False, True) for u in repo.addresses(name, push)] if repo else []
    links = [detect.link_key(u if "://" in u else "ssh://" + re.sub(r":(?!\d+/)/?", "/", u, count=1)) for u in dict.fromkeys(urls)]
    return [link[5:] for link in links if link]
