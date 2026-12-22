"""What runs in a container or on another machine: the folders of this machine that it can reach, and what of it counts here."""
from __future__ import annotations

import os
import re

from . import places
from .common import Pattern, is_within
from .programs import CONTAINERS
from .shell import HOLE, Arg, option_values

# What counts wherever a program runs: where it sends something, which secrets it shows or sends, what it publishes, what it does to data.
ANYWHERE = r"net-.*|email-.*|secret-.*|command-.*|learned-block|env-dump|remote-.*|push-address|access-grant|tunnel|self-tamper|settings-change|data-loss"
# Files, services and rights are a container's own, and it is easily made anew. Another machine is somebody's.
COUNTS = {"container": Pattern(ANYWHERE), "machine": Pattern(ANYWHERE + r"|destroy.*|privilege|persistence|control-off|unreadable|downloaded-code")}
# Refused on this machine, and a question there: a container is made to run what nobody trusts, and the guard of this machine does not
# work on another one.
ASKED = {"container": {"remote-exec", "self-tamper"}, "machine": {"privilege", "self-tamper"}}
WHERE = {"container": "In a container: ", "machine": "On another machine: "}
NEIGHBOUR = Pattern(r"[\w-]+|.+\.(?:local|internal|svc|lan)")          # names in the network of a container


def counts(finding, kind):
    """The answer that something in a container or on another machine gets here, or None when it is their own business."""
    if not COUNTS[kind].fullmatch(finding.rule) or finding.rule == "net-unlisted" and NEIGHBOUR.fullmatch((finding.key or "")[5:]):
        return None
    if kind == "container" and finding.rule == "remote-control" and finding.level == "ask":          # it opens a port of its own
        return None
    return "ask" if finding.rule in ASKED[kind] else finding.level


def apart(path=""):
    """Stands for a place that only the container has: the rules about files have nothing to say there."""
    return places.TEMP_DIRS[0] + "/inside" + path


class Shared:
    """The folders of this machine that `docker run` gives a container, with -v A:B or --mount type=bind,src=A,dst=B, under their names there."""

    def __init__(self, run, home):
        self.folders, self.home, self.start = {}, home, run.folder or "/" + HOLE
        for value in option_values(run.args, "v", "volume") if run.prog in CONTAINERS else ():
            for text in value.texts:
                m = re.fullmatch(r"(.+?):(/[^:]*)(?::[\w,]*)?", text)
                if m and re.match(r"[/.~$%s]" % HOLE, m.group(1)):          # any other word is the name of a volume
                    self.put(m.group(2), m.group(1), value.dynamic)
        for value in option_values(run.args, "", "mount"):
            for text in value.texts:
                named = dict(part.partition("=")[::2] for part in text.split(","))
                here, there = (next((named[n] for n in names if n in named), "") for names in (("src", "source"), ("dst", "destination", "target")))
                if here and there and named.get("type") == "bind":
                    self.put(there, here, value.dynamic)

    def put(self, there, here, dynamic):
        path = os.path.normpath(os.path.join(self.start, re.sub(r"^~(?=/|$)", self.home, here)))
        self.folders[os.path.normpath(there)] = Arg(path, dynamic and here[0] != "~" or HOLE in path)          # the reader does not know ~:/x

    def here(self, path, folder=None):
        """What this machine calls a file or folder of the container: Arg, or None for one that it does not have. A folder that holds
        shared ones stands for those: `rm -rf /*` empties them too."""
        path = os.path.normpath(os.path.join(folder or "", path))
        base = re.sub(r"/\*$", "", path) or "/"
        inside = max((f for f in self.folders if f == path or path.startswith(f.rstrip("/") + "/")), key=len, default=None)
        if inside is not None:
            known = self.folders[inside]
            return Arg([t.rstrip("/") + path[len(inside.rstrip("/")):] for t in known.texts], known.dynamic)
        below = [a for f, a in self.folders.items() if path.startswith("/") and f.startswith(base.rstrip("/") + "/")]
        return Arg([t for a in below for t in a.texts], any(a.dynamic for a in below)) if below else None

    def cwds(self, folder, project):
        """Which folders of this machine a relative name may refer to. Where the image starts is not written in the command."""
        if folder is not None:
            known = self.here(folder)
            return known.texts if known is not None else [apart()]
        return [a.text for a in self.folders.values() if is_within(a.text, project) or is_within(project, a.text)] or [apart()]

    def renamed(self, arg):
        """An argument with the names that its files have on this machine."""
        texts, dynamic = [], arg.dynamic

        def name(path):
            nonlocal dynamic
            known = self.here(path)
            dynamic = dynamic or known is not None and known.dynamic
            return known.texts if known is not None else [apart(os.path.normpath(path))]
        for text in arg.texts:
            m = re.fullmatch(r"(--?[\w-]+=|-[A-Za-z]|@|\w+=|)(/[^\s'\"]*)", text)
            if m:
                texts += [m.group(1) + t for t in name(m.group(2))]
            else:                                 # in code, the strings that hold a path
                texts.append(re.sub(r"(?<=['\"`])/[^'\"`\s]*", lambda m: name(m.group(0))[0], text))
        return Arg(list(dict.fromkeys(texts)), dynamic, arg.glob)

    def program(self, run):
        """The same program as seen from this machine."""
        out = run.like(run.prog, [self.renamed(a) for a in run.args], self.renamed(Arg(run.path)).text)
        for name in ("reads", "others", "writes"):
            setattr(out, name, [self.renamed(a) for a in getattr(run, name)])
        return out
