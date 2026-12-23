"""Where files came from: written by the agent, fetched from the network, taken out of an archive, or made of such a file. The calls that come
later have to know, or code that one call brings here would run in the next as if it had always been part of the project."""
from __future__ import annotations

import contextlib
import itertools
import os
import re

from . import detect
from .common import Pattern, digest
from .edits import edit_of, put_in
from .files import COPIES, NO_FILE, copied, from_bucket
from .editors import effects
from .programs import CURL_LONG, VI, WGET_LONG
from .sed import actions
from .shell import HOLE, ITS_INPUT, MAX_CHOICES, NOWHERE, Arg, editor_commands, option_values, options, positional, printed, sed_script

FETCHERS = {"curl", "wget", "wget2", "http", "https", "xh", "xhs", "aria2c", "axel", "lynx", "w3m", "links", "fetch"}
# How they are told where to put things: letters and long options with a value, the options that name the file, and the folder, those that take the
# name from the address (always, when there is none), and those with which only the server knows it (* when nothing names it).
PUTS = {name: (letters, set(long.split()) if isinstance(long, str) else long, *(None if x is None else set(x.split()) for x in rest))
        for names, letters, long, *rest in (
            ("curl", "AbcCdDeEFHKmoPQrTtuUwxXyYz", CURL_LONG, "o output", "output-dir", "O remote-name remote-name-all", "J remote-header-name K config"),
            ("wget wget2", "aABDeGiIloOPQRtTUwX", WGET_LONG, "O output-document", "P directory-prefix", None,
             "i input-file r recursive m mirror p page-requisites x force-directories content-disposition trust-server-names"),
            ("aria2c", "dijklmostxMTOuU", "dir out input-file log split max-connection-per-server torrent-file metalink-file header checksum user-agent referer",
             "o out", "d dir", None, "*"),
            ("axel", "nsoUHTN", "output num-connections max-speed user-agent header timeout", "o output", "", None, "*"),
            ("fetch", "oBiNrSTw", "output", "o output", "", None, ""),
            ("http https xh xhs", "oaAsphPb", "output auth auth-type style print session session-read-only proxy timeout verify cert cert-key format-options",
             "o output", "", "d download", "d download")) for name in names.split()}
ADDRESS = Pattern(r"(?:\w+://|(?=[^/]*\.))([^/?#]+)/?([^#]*)")
RSYNC_TAKES = ("efBTM", ("rsh", "rsync-path", "exclude", "include", "files-from", "port", "filter", "temp-dir", "partial-dir", "exclude-from",
                         "include-from", "password-file", "log-file", "compare-dest", "copy-dest", "link-dest", "backup-dir", "suffix", "max-size",
                         "min-size", "timeout", "bwlimit", "out-format", "chmod", "chown"))
ON_MACHINE = Pattern(r"(?:(?:rsync|scp|sftp)://)?(?:[\w.-]+@)?([\w-]+(?:\.[\w-]+)*):.*")
# Options that name the file into which one of these writes a text. A compiler writes none.
TEXT_INTO = {**dict.fromkeys(("sort", "shuf", "iconv", "gpg", "base64", "base32", "uudecode"), ("o", "output")), "openssl": ("", "")}
OR = "\x1e"                     # in the text of a draft: between what one shell and what another one would have written there
# Programs that undo the packing of one file, those that pack as well, and how each of the others is told to take things out.
UNPACKS_ONE = {"gunzip", "bunzip2", "unxz", "unlzma", "uncompress", "unzstd", "unlz4", "unpigz", "pigz", "gzip", "bzip2", "lbzip2", "pbzip2", "xz", "lzma",
               "zstd", "lz4", "lzop", "brotli"}
TAKES_OUT = {name: Pattern(how) for names, how in (
    ("7z 7za 7zr 7zz 7zzs p7zip rar unrar", r"(?:-\S+ )*[xe]\b.*"), ("cpio", r"(?!.*(?:^| )-\w*t).*(?:^| )(?:-\w*i|--extract).*"), ("ar", r"-?\w*x.*"),
    ("jar", r"-?\w*x.*|.*--extract.*"), ("dpkg dpkg-deb", r"(?:.* )?(?:-[xXRe]|--(?:vextract|extract|raw-extract|control)) .*"),
    ("unzip", r"(?!(?:-\w+ )*-(?!\w*[od])\w*[lptvzZc]).*"), ("unar aunpack dtrx innoextract msiextract", ".*"), ("atool", r".*(?:^| )(?:-x|--extract).*"),
    ("patool asar", r"(?:.* )?(?:extract|extract-file|ef?)\b.*"), ("cabextract", r"(?!.*(?:^| )(?:-\w*[ltp]|--(?:list|test|pipe))).*"),
    ("unsquashfs", r"(?!.*(?:^| )-(?:l|s|cat|stat|mkfs)).*"), ("pax", r".*(?:^| )-\w*r.*"), ("ditto", r".*(?:^| )-\w*x.*"),
    ("python", r"(?:-\w+ )*-m (?:zip|tar)file (?:.* )?(?:-e|--extract)\b.*")) for name in names.split()}
MANY = 200                      # so many new files in one folder are too many to be remembered by name
MOST = 3_000                    # and so many are too many to look at


# --------------------------------------------------------------------------
# What one program brings
# --------------------------------------------------------------------------
def fetched(run):
    """(addresses, files, folder, more) of a program in FETCHERS: the names that it puts things under, the folder that it puts them into, and
    whether others may come whose names only the server knows."""
    letters, long, out, into, by_address, unnamed = PUTS.get(run.name) or ("", (), set(), set(), set(), set())
    opts, words = options(run.args, letters, long)
    given, told = {n for n, _ in opts}, any(n in out for n, _ in opts)
    addresses = [a for a in words + [v for n, v in opts if n == "url" and v is not None] if a.dynamic or ADDRESS.match(a.text) or run.name == "curl"]
    files, more = [v for n, v in opts if n in out and v is not None and v.text != "-"], bool(given & unnamed) or "*" in unnamed and not told
    if by_address is None and not told or by_address and given & by_address:
        for a in addresses:
            names = [name_in(t, run.name) for t in a.texts]
            more = more or any(HOLE in n or "$" in n for n in names)
            files.append(Arg(names, a.dynamic))
    folder = next((v for n, v in opts if n in into and v is not None), None)
    if folder:
        files = [Arg([os.path.join(d, t) for d in folder.texts for t in f.texts], f.dynamic or folder.dynamic) for f in files]
    return addresses, files, folder, more


def name_in(address, prog):
    """The name under which a page is kept when nobody says one. Only wget keeps what stands behind a question mark."""
    m = ADDRESS.match(address)
    path = m.group(2) if m else address
    return (path if "wget" in prog and not path.endswith("/") else path.split("?")[0]).split("/")[-1] or "index.html"


def takes_out(run):
    """Does this take files out of an archive? Making one, or listing what is in it, does not."""
    prog, words = run.name, run.words()
    text, short = " ".join(words), "".join(t[1:] for t in words if re.fullmatch(r"-[a-zA-Z0-9]+", t))
    if prog in ("tar", "bsdtar", "gtar", "star"):
        letters = short + (words[0] if words and re.fullmatch(r"[a-zA-Z]+", words[0]) else "")
        extracts = "x" in letters or re.search(r"(?:^| )--(?:ex|get)", text)
        return bool(extracts) or not (set(letters) & set("ctruA") or re.search(r"(?:^| )--(?:create|list|append|update|diff|compare|delete|cat)", text))
    if prog in UNPACKS_ONE:
        undoes = prog.startswith("un") or prog in ("gunzip", "bunzip2") or "d" in short or re.search(r"(?:^| )--(?:de|un)comp", text)
        return bool(undoes) and not (set(short) & set("clt") or re.search(r"(?:^| )--(?:std|to-std|list|test)", text))
    return prog in TAKES_OUT and TAKES_OUT[prog].fullmatch(text) is not None


def brought(run):
    """(origin, folder, new) when a program gets a folder, or files into a folder, from somewhere else: gh repo clone, npx degit, svn checkout, gh
    release download. The folder is None when that is the one it runs in. `new`: nothing else is in it."""
    prog, home = run.name, "gitlab.com/" if run.name == "glab" else "github.com/"
    words = positional(run.args, "RpODnurb", ("repo", "pattern", "output", "dir", "name", "upstream-remote-name", "revision", "rev", "username", "password", "branch",
                                              "depth", "config-option", "config-dir", "mode", "provider", "auth", "template", "asset-name"))
    texts = [w.text for w in words]
    if prog in ("gh", "glab") and texts[:2] in (["release", "download"], ["run", "download"], ["job", "artifact"]):
        owner = next((v.text for v in option_values(run.args, "R", "repo")), "")
        return home + owner.lower() if owner.count("/") == 1 else home[:-1], next(option_values(run.args, "D", "dir"), None), False
    if prog in ("gh", "glab") and texts[:2] == ["repo", "clone"]:
        words = words[2:]
    elif prog in ("svn", "hg") and texts[:1] in (["checkout"], ["co"], ["export"], ["clone"]):
        words = words[1:]
    elif prog not in ("degit", "tiged", "giget"):
        return None
    if not words:
        return None
    source = re.sub(r"^(?:github|gh|gitlab):|#.*|\.git$|(?<!/)/+$", "", words[0].text)
    link = detect.link_key(source) if "://" in source else None
    origin = link[5:] if link else home + source.lower() if re.fullmatch(r"[\w-]+/[\w.-]+(?:/.*)?", source) else detect.host_of(source) or "an unknown address"
    folder = words[1] if len(words) > 1 else None if prog in ("degit", "tiged", "giget") else Arg(source.split("/")[-1] or ".")
    return origin, folder, folder is not None


def between(run):
    """(the machines that the places of a copy with scp or rsync are on, None for this one, and the places)."""
    words = positional(run.args, *(RSYNC_TAKES if run.prog == "rsync" else ("cFiJloPSDX", ()))) if run.prog in ("scp", "rsync", "ditto") else []
    there = [ON_MACHINE.fullmatch(w.text) for w in words]
    return [m and m.group(1) for m in there], words


def from_machine(run):
    """(host, sources, target) when scp or rsync copy something from another machine to this one; else None."""
    there, words = between(run)
    return (next(filter(None, there)), words[:-1], words[-1]) if len(words) > 1 and any(there[:-1]) and not there[-1] else None


def onto_machine(run):
    """(host, sources, target) when scp or rsync copy something from this machine to another one; else None."""
    there, words = between(run)
    return (there[-1], words[:-1], words[-1]) if len(words) > 1 and there[-1] and not any(there[:-1]) else None


def names_there(target, name, contents):
    """The names that something may get at the other end, where nobody here can see whether the target is a folder. `contents`: rsync -a x/ …"""
    if contents or os.path.basename(target) == name:
        return [target]
    ends = [os.path.splitext(x)[1] for x in (target, name)]
    inside = os.path.join(target, name)
    return [inside] if not target or target[-1] in "/~." or ends[0] != ends[1] else [target] if ends[0] else [target, inside]


def copies_here(run):
    """[(source, target)] of a copy from one place on this machine to another."""
    there, words = between(run)
    return copied(run) if run.prog in COPIES else [] if any(there) else [(source, words[-1]) for source in words[:-1]]


# --------------------------------------------------------------------------
# What a program writes
# --------------------------------------------------------------------------
def only_its_input(run):
    """Does this cat print what it is given, and nothing else?"""
    return all(ITS_INPUT.fullmatch(w.text) for w in positional(run.args))


def fed_texts(run):
    """What a program may read on its input, when the command spells it out; else None."""
    if run.stdin is not None or run.reads:
        return None if run.reads else [run.stdin]
    inner = {id(x) for r in run.pipe_from for x in r.feeds()}
    sources = [r for r in run.pipe_from if id(r) not in inner]
    if len(sources) != 1:                                    # { echo a; echo b; } | tee x
        return None
    return fed_texts(sources[0]) if sources[0].name == "tee" or sources[0].name == "cat" and only_its_input(sources[0]) else printed(sources[0])


def told_editor(run):
    """The commands that vi, ex or ed gets, in its options and on its input."""
    return "\n".join([editor_commands(run.args)] + (fed_texts(run) or []))


def texts_into(run, prog):
    """The files into which this writes a text without a > or a tee: dd of=x, sort -o x, sed 'w x'."""
    if prog == "sed":
        return [Arg(name.strip()) for letter, name in actions("\n".join(a.text for a in sed_script(run.args)[0])) if letter == "w" and name.strip()]
    if prog in VI:
        return [Arg(name) for letter, name in effects(told_editor(run)) if letter == "w"]
    if prog == "dd":
        return [Arg(a.text[3:], a.dynamic) for a in run.args if a.text.startswith("of=")]
    named = [b for a, b in zip(run.args, run.args[1:]) if a.text == "-out"] if prog == "openssl" else positional(run.args)[1:2] if prog == "xxd" else []
    return [a for a in named + list(option_values(run.args, *TEXT_INTO.get(prog, ("", "")))) if not NO_FILE.fullmatch(a.text) and a.text != "-"]


# --------------------------------------------------------------------------
# What a command leaves behind
# --------------------------------------------------------------------------
class Origins:
    """Part of Rules: which files the command writes, fetches, copies and unpacks, for what it runs then and for the calls after it."""

    def places_of(self, targets, reader):
        return [self.absolute(text, cwd or NOWHERE) for t in targets for text in t.texts if not re.search("[$%s]" % HOLE, text) for cwd in reader.cwds]

    def from_outside(self):
        """{path: "net:WHERE"} for all files and folders that are known to be from somewhere else."""
        return {**{p: came for p, came in self.wrote.items() if came.startswith("net:")}, **self.cloned,
                **{p: came for p, came in {**self.origins, **self.copies}.items() if came.startswith("net:")},
                **{p: "net:" + host for p, host in self.downloads.items()}}

    def came_from(self, run, reader):
        """Where something that this program reads, or the program itself, came from: "net:WHERE", or None when it was always here."""
        outside = self.from_outside()
        for r in [run] + run.feeds() if outside else ():
            named = [Arg(a.text[3:]) if r.name == "dd" and a.text.startswith("if=") else a for a in r.args[:200]]
            for path in self.places_of([Arg(r.path)] * ("/" in r.path) + r.reads + named, r if r.cwds else reader):
                found = next((outside[p] for p in within(path) if p in outside), None)
                if found:
                    return found
        return None

    def note_draft(self, run, prog, reader):
        """Text that this command puts in a file: cat > x <<EOF, echo … > x, printf … | tee x."""
        for file, new in put_in(run, told_editor(run) if prog in VI else "") if not run.remote else ():
            for path in self.places_of([file], reader):
                self.edits[path] = self.edits.get(path, []) + new
        targets = [t for t in run.writes + (positional(run.args) if prog in ("tee", "sponge") else []) if not NO_FILE.fullmatch(t.text)]
        into = self.places_of(texts_into(run, prog), reader)
        if prog in FETCHERS or not (targets or into):
            return
        came, written, added = self.came_from(run, reader), self.places_of(targets, reader), self.places_of(run.added, reader)
        for path in into + written:
            if path not in added:
                self.kept.discard(path)
            elif path not in self.drafts:
                self.kept.add(path)
            self.origins[path] = came or path in added and self.origins.get(path) or ""
        for path in into:
            self.drafts[path] = None
        texts = fed_texts(run) if prog in ("tee", "sponge") or prog == "cat" and only_its_input(run) else printed(run)
        changed = edit_of(run) if not texts else None
        was = self.places_of(changed[:1], reader) if changed else []
        own, before = all(p in self.made_from.get(p, ()) or p not in self.drafts for p in was), [self.drafts[p] for p in was if self.drafts.get(p)]
        for path in written:
            earlier, new = self.made_from.pop(path, None), path not in self.drafts                 # what it holds if this here does not run
            if was:
                self.edits[path] = list(dict.fromkeys(before + [t for p in [path] + was for t in self.edits.get(p, ())] + changed[1]))
                self.drafts[path] = None
                if changed[2] and own and (new or earlier == set(was)):
                    self.made_from[path] = set(was)
                continue
            held = self.drafts.get(path, "")
            both = [b + "\n" * bool(b) + t for b in held.split(OR) for t in texts] if texts and held is not None else []
            self.drafts[path] = OR.join(both) if 0 < len(both) <= MAX_CHOICES else None

    def note_download(self, run, prog, reader, files):
        """Which files hold something from the network, so that running them is noticed."""
        targets, addresses = list(run.writes), []
        if prog in FETCHERS:
            addresses, names, folder, more = fetched(run)
            targets += names
            if more:
                self.unpacks = True
                self.fill([folder] if folder else [], run, reader, "net:" + (first_host(addresses) or "an unknown address"))
        elif copies_here(run) and not takes_out(run):
            self.note_copy(run, reader, files)
        else:
            self.note_folder(run, prog, reader)
        if prog not in FETCHERS:
            feeder = next((r for r in run.feeds() if r.name in FETCHERS), None)
            if feeder is None:
                return
            addresses = fetched(feeder)[0] or [a for a in feeder.args if "://" in a.text]
            targets += positional(run.args) if prog in ("tee", "sponge") else \
                [target for source, target in copied(run) if ITS_INPUT.fullmatch(source.text)] if prog in COPIES else texts_into(run, prog)
        host = first_host(addresses) or "an unknown address"
        for path in self.places_of(targets, reader):
            files[path] = host
            self.drafts.pop(path, None)

    def note_folder(self, run, prog, reader):
        """What comes with a whole folder: out of an archive, from a repository, a bucket or another machine."""
        whole, bucket, machine, over = brought(run), from_bucket(run), from_machine(run), onto_machine(run)
        if over:                                    # scp x.sh vps:/tmp/, for the `ssh vps sh /tmp/x.sh` that may follow
            (host, sources, target), known = over, self.from_outside()
            for source, old in ((s, p) for s in sources if known for p in self.places_of([s], reader)):
                came = next((known[p] for p in within(old) if p in known), None)
                for text in [t.split(":", 1)[1] for t in target.texts if ":" in t] if came else ():
                    for new in names_there(text, os.path.basename(old), prog == "rsync" and source.text.endswith("/")):
                        self.copies[host + ":" + self.absolute(new, "/" + HOLE)] = came
        elif whole:
            self.unpacks, (origin, folder, new) = True, whole
            for path in self.places_of([folder] if new else [], reader):
                self.cloned[path] = "net:" + origin
            for path in self.places_of([] if new else option_values(run.args, "O", "output"), reader):
                self.copies[path] = "net:" + origin
            if not new:
                self.fill([folder] if folder else [], run, reader, "net:" + origin)
        elif bucket and bucket[1][-1].text != "-" or machine:
            _, sources, target = machine or (None, bucket[1][:-1], bucket[1][-1])
            origin = "net:" + (machine[0] if machine else sources[0].text.split("://")[-1].split("/")[0])
            self.fill([target], run, reader, origin)
            for path in self.places_of([Arg([p for t in target.texts for s in sources for x in s.texts for p in (t, os.path.join(t, os.path.basename(x.rstrip("/"))))])], reader):
                self.copies[path] = origin
        elif takes_out(run):
            self.unpacks, came = True, self.came_from(run, reader)
            feeder = next((r for r in run.feeds() if r.name in FETCHERS), None)
            if came or feeder:
                self.fill([], run, reader, came or "net:" + (first_host(fetched(feeder)[0]) or "an unknown address"))

    def fill(self, folders, run, reader, origin):
        """Things come from there into a folder, under names that the command does not say: the one it runs in, or any that its words name."""
        texts = [m.group(1) or t for a in run.args[:60] for t in a.texts if len(t) < 300 for m in [re.match(r"(?:-[a-zA-Z]|--[\w-]+=)(.+)|", t)]] if not folders else []
        known = self.from_outside()
        for path in dict.fromkeys(self.places_of([*folders, Arg("."), *map(Arg, texts)], reader)):
            self.fills[os.path.dirname(path) if path in known and not os.path.isdir(path) else path] = origin

    def note_copy(self, run, reader, files):
        """A copy is what the file was: written or downloaded in this session, or in this command."""
        for source, target in copies_here(run):
            if ITS_INPUT.fullmatch(source.text):                      # cp /dev/stdin x.sh <<EOF
                texts = fed_texts(run) or [None]
                for new in self.places_of([target], reader):
                    for b in (new, os.path.join(new, os.path.basename(source.text))):
                        self.drafts[b] = texts[0] if len(texts) == 1 else OR.join(texts)
                continue
            outside = self.from_outside()
            for old in self.places_of([source], reader):
                theirs = next((outside[p] for p in within(old) if p in outside), None)                       # cp clone/x.sh .
                below = [p for p in self.of_this_session(files) | self.cloned.keys() if p == old or p.startswith(old + "/")] or [old] * bool(theirs)
                if theirs and (source.glob or os.path.isdir(old) or old in self.cloned):
                    self.fill([target], run, reader, theirs)
                for a, new in itertools.product(below, self.places_of([target], reader)):
                    came = self.wrote.get(a) or self.copies.get(a) or theirs
                    for b in (new + a[len(old):], os.path.join(new, os.path.basename(old)) + a[len(old):]):
                        for table in (files, self.drafts, self.origins):
                            if a in table:
                                table[b] = table[a]
                        for table in (self.made_from, self.edits):
                            table.pop(b, None)
                            if a in table:
                                table[b] = table[a]
                        if came and not os.path.isdir(b):                               # then it goes inside
                            if came.startswith("net:") and (os.path.isdir(a) or a in self.cloned):
                                self.cloned[b] = came
                                continue
                            self.copies[b] = came
                            self.drafts.setdefault(b, self.text_of(a))

    def sent_there(self, run):
        """Where the files came from that this session copied to the machine to which this ssh leads, under the names that they have there."""
        host = next((re.sub(r"^(?:ssh://)?(?:[^@/]*@)?|:\d+$", "", w.text) + ":" for w in positional(run.args, "BbcDEeFIiJLlmOopQRSWw")[:1]), "?") if run else "?"
        return {p[len(host):]: came for p, came in {**self.wrote, **self.copies}.items() if p.startswith(host)}

    def leaves(self):
        """What the calls after this one have to know, if it runs: {path: [origin, whether it is a folder]}, and {folder: origin} for those into which
        things come under names that the command does not say."""
        outside, left = self.from_outside(), {}
        named = next((came for path, came in outside.items() if os.path.basename(path) in (self.command or "")), "agent") if self.by_code else "agent"
        for path in {**self.drafts, **self.edits}:
            stays = came_with(path, self.wrote) if path not in self.drafts or path in self.kept else ""     # what was changed or added to is still theirs
            left[path] = [self.origins.get(path) or (named if path in self.by_code else "") or stays or "agent", False]
        left.update({path: [came, False] for path, came in self.copies.items()})
        left.update({path: ["net:" + host, False] for path, host in self.downloads.items()})
        left.update({path: [came, True] for path, came in self.cloned.items()})
        return left, dict(self.fills)


def within(path):
    """A path and every folder above it."""
    while True:
        yield path
        above = os.path.dirname(path)
        if above == path:
            return
        path = above


def came_with(path, wrote):
    """Where a file came from, by its own name or with a folder; "" when it was always here."""
    return next((wrote[p] for p in within(path) if p in wrote), "")


def first_host(addresses):
    return next((h for a in addresses for t in a.texts for h in [detect.host_of(t)] if h), None)


# --------------------------------------------------------------------------
# From one call to the next
# --------------------------------------------------------------------------
def listing(folder):
    """{mark: path} of what a folder holds, to see later what came in; None when it holds too much, and {} when there is none. The first
    eight letters of a mark are the same as long as nothing else has the name, the rest changes with what is in it."""
    out = {}
    with contextlib.suppress(OSError):
        with os.scandir(folder) as entries:
            for entry in entries:
                if len(out) >= MOST:
                    return None
                st = entry.stat(follow_symlinks=False)
                out[digest("%s %d" % (entry.name, st.st_ino), 8) + digest(str(st.st_ctime_ns), 4)] = os.path.join(folder, entry.name)
    return out


def arrived(folder, before, since):
    """What came into this folder since its listing had only the marks in `before`, which was at `since`; the folder itself when that is too
    much to remember."""
    now = listing(folder)
    if now is None or before is None:
        return [folder]
    known, new = {mark[:8] for mark in before}, []
    for mark, path in now.items():
        if mark not in before:
            new += newer(path, since) if mark[:8] in known and os.path.isdir(path) and not os.path.islink(path) else [path]
    return new if len(new) <= MANY else [folder]


def newer(folder, since):
    """What is new in a folder that was there already: what changed after `since`, by the clock of its disk. The folder itself when there is too
    much of it, and when that clock tells nothing."""
    found, todo, looked = [], [folder], 0
    while todo:
        here = todo.pop()
        fresh, older = [], 0
        with contextlib.suppress(OSError):
            with os.scandir(here) as entries:
                for entry in entries:
                    looked += 1
                    if looked > MOST:
                        return [folder]
                    if entry.stat(follow_symlinks=False).st_ctime_ns > since:
                        fresh.append(entry)
                    else:
                        older += 1
        if fresh and not older and here != folder:
            found.append(here)                               # all of it is new
        else:
            todo += [e.path for e in fresh if e.is_dir(follow_symlinks=False)]
            found += [e.path for e in fresh if not e.is_dir(follow_symlinks=False)]
    return found if 0 < len(found) <= MANY // 4 else [folder]


def as_it_is(path):
    """Names a file the way it is now, so that a person's yes to running it holds until something changes it. None when there is no such file."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return "run %s %d %d %d" % (os.path.realpath(path), st.st_ino, st.st_size, st.st_mtime_ns)
