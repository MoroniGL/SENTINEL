"""Changes that a command makes to a file which is there already: `sed -i`, `npm pkg set`, or jq into a new file that takes its place.
What such a change puts in is judged when something in the same command runs the file."""
from __future__ import annotations

import json
import re

from .common import Pattern
from .editors import effects
from .flow import STRING, string_at
from .programs import VI
from .sed import actions
from .shell import HOLE, ITS_INPUT, Arg, options, positional, sed_script

SWAP = Pattern(r"s([^\w\s\\])((?:\\[\s\S]|(?!\1)[^\\])*)\1((?:\\[\s\S]|(?!\1)[^\\])*)\1")                    # s/old/new/
ADDS = Pattern(r"(?m)^[^\S\n]*(?:(?:\d+|\$|/(?:\\.|[^/\\\n])*/)\s*)?[aic](?:\\\n?|\s)\s*(.+)")                     # $a text
SWAPS_ONLY = Pattern(r"(?:\s*(?:(?:\d+|\$|/(?:\\.|[^/\\\n])*/)\s*)?(?:%s[gIip\d]*|d)\s*(?:[;\n]|$))+" % SWAP.pattern)
# A filter of jq that sets values, and does not work them out: no functions, no strings put together.
SETS_VALUES = Pattern(r"[\s|=(){}\[\],:*?]|\+=|\"\"|\.[\w$-]*|\$\w+|(?<!\w)\w+(?=\s*:)|\d[\d.]*|true\b|false\b|null\b|del\b")
JQ_STRING = Pattern(r'"(?:[^"\\]|\\.)*"')
# These say nothing to npm about what to run, whatever $v is.
SAYS_WHO = Pattern(r"(?:\s*(?:^|\|)\s*\.(?:version|name|description|author|license|homepage|private)\s*=\s*(?:\$\w+|\"\"|true|false)\s*)+")
# Code, without what is in its strings, that brings something in from elsewhere, or puts a text together.
WORKED_OUT = Pattern(r"(?i)fetch|https?\b|request|urllib|socket|process\.|exec|spawn|popen|system|stdin|input|environ|\benv\b|argv|eval|atob|charcode"
                     r"|chr\(|b64|base64|hex|codecs|buffer|bytes|tostring|decode|escape|import__|\bf[\"']|[\"']\s*%|glob|listdir|readdir"
                     r"|\b(?:join|format\w*|revers\w*|split|slice|concat|repeat|at|pad\w*|map|reduce)\s*\("
                     r"|[\"'`]\s*\+|\+\s*[\"'`]|\+=|Function|lambda|=>")
READS = Pattern(r"(?:(?<![\w$])|(?<=\.))(?:open|require|import|Path|read\w*|load\w*)\s*\(\s*(?:(?=['\"`])|([A-Za-z_$][\w$.]*)\s*(\()?)")
NO_TEXT = {"", "fs", "node:fs", "path", "node:path", "fs/promises", "utf8", "utf-8", "w", "r", "r+", "\n"}            # strings in code that say nothing
FILE_NAME = Pattern(r"(?=.*[/.])[\w./@-]*[A-Za-z][\w-]*\.[A-Za-z]\w{0,9}|[\w.-]*/[\w./-]+")
MANIFEST = Arg("package.json")


def new_texts(script):
    """What `s/old/new/` and `a text` put in, with … for what stood there before."""
    def plain(new, mark=""):
        new = new.replace("\\" + mark, mark) if mark else new
        return re.sub(r"\\([\s\S])", r"\1", re.sub(r"(?<!\\)&|\\\d", HOLE, new.replace("\\n", "\n")))
    return [plain(m.group(3), m.group(1)) for m in SWAP.finditer(script)] + [plain(m.group(1)) for m in ADDS.finditer(script)]


def put_in(run, told=""):
    """[(file, texts)]: the files that this changes where they are, and what it puts in. A text of the kind {"scripts": …} is what npm will read.
    `told`: the commands that an editor gets."""
    prog, words = run.prog, run.words()
    if prog == "sed" and any(re.match(r"-[a-zA-Z]*i|--in-place", t) for t in words):
        scripts, _, files = sed_script(run.args)
        new = [t for s in scripts for text in s.texts for t in new_texts(text)]
    elif prog in ("perl", "ruby") and any(re.match(r"-[a-hj-zA-Z0-9]*i", t) for t in words):
        opts, files = options(run.args, "eEIMm", (), "i")
        new = [t for n, v in opts if n in ("e", "E") and v is not None for text in v.texts for t in new_texts(text)]
    elif prog in VI:
        did = effects(told)
        new = [t for letter, t in did if letter == "a"] + new_texts(told) + [t for a, b in re.findall(r"\"([^\"\n]*)\"|'([^'\n]*)'", told) for t in (a, b) if t]
        files = [w for w in positional(run.args, "cSsuUTwWitqp", ("cmd",)) if w.text[:1] not in ("+", "!")] + [Arg(t) for letter, t in did if letter == "o"]
    elif prog == "yq" and any(re.fullmatch(r"-[a-zA-Z]*i|--in-?place", t) for t in words):
        told = [a for a in positional(run.args) if a.text not in ("e", "eval", "ea", "eval-all")]
        new, files = [string_at(m.group())[0] for m in JQ_STRING.finditer(told[0].text)] if told else [], told[1:]
    elif prog == "sd":
        told = positional(run.args, "nf", ("max-replacements", "flags"))
        new, files = [a.text for a in told[1:2]], told[2:]
    elif prog in ("npm", "pnpm", "yarn", "bun"):
        told, files, scripts = [a.text for a in positional(run.args)], [MANIFEST], {}
        if told[:2] == ["pkg", "set"]:
            for name, _, value in (t.partition("=") for t in told[2:]):
                m = re.fullmatch(r"scripts(?:\.(.+)|\[(.+)\])", name)
                if m:
                    scripts[(m.group(1) or m.group(2)).strip("\"'")] = value.strip('"') if "--json" in words else value
                elif name == "scripts":
                    scripts.update(json_object(value))
        elif told[:1] == ["set-script"] and len(told) > 2:
            scripts[told[1]] = told[2]
        if not scripts:                              # npm run, npm ci: the file stays what it was
            return []
        new = [json.dumps({"scripts": scripts})]
    else:
        return []
    return [(f, new) for f in files]


def json_object(text):
    try:
        found = json.loads(text)
    except (ValueError, RecursionError):
        return {}
    return found if isinstance(found, dict) else {}


def edit_of(run):
    """(file, texts, sure) of what this prints: one file with some values changed in it, and the texts that it puts in. Not `sure`: more may come
    in, or a text may be put together from several, and nobody can say what it will be. None when it prints something else."""
    files, new, sure, chain = [], [], True, [run]
    for r in chain:                                  # what stands in a $(…) is judged as a part of the argument
        chain += [p for p in r.pipe_from if not p.sub and not any(p is q for q in chain)]
        args, values = r.args, []
        if r.prog in ("jq", "gojq", "yq"):
            args, given = [], list(r.args)
            while given:
                a = given.pop(0)
                if a.text in ("--arg", "--argjson") and len(given) > 1:
                    values.append(given[1])
                    del given[:2]
                elif not re.fullmatch(r"-[rcSMCaeP]+|--(?:tab|raw-output|compact-output|sort-keys|exit-status)", a.text):
                    args.append(a)
            told = args[0].text if args else ""
            if SAYS_WHO.fullmatch(JQ_STRING.sub('""', told)) and [plain_path(a.text) for a in args[1:] + r.reads] == [MANIFEST.text]:
                values = []
            new += [v.text for v in values]
        sure = sure and not r.remote and r.stdin is None and not any(a.dynamic or a.glob or len(a.texts) > 1 for a in args + values + r.reads)
        files += r.reads
        if r.prog in ("jq", "gojq", "yq"):
            sure = sure and bool(args) and not any(a.text.startswith("-") for a in args) and not SETS_VALUES.sub("", JQ_STRING.sub('""', told)) \
                and "\\(" not in told
            new += [string_at(m.group())[0] or "" for m in JQ_STRING.finditer(told) if not re.match(r"\s*:", told[m.end():])]              # not {"name": …}
            files += args[1:]
        elif r.prog == "sed":
            scripts, programs, words = sed_script(r.args)
            script = "\n".join(s.text for s in scripts)
            sure = sure and not programs and not actions(script) and SWAPS_ONLY.fullmatch(script) is not None
            new += new_texts(script)
            files += words
        elif r.prog == "git" and re.fullmatch(r"show [\w./@^~-]+:[\w./@-]+", " ".join(r.words())):
            files.append(Arg(r.args[1].text.partition(":")[2]))
        elif r.prog == "cat" or r.prog in ("sponge", "tee") and r is run:
            files += [a for a in positional(r.args) if not ITS_INPUT.fullmatch(a.text)] if r.prog == "cat" else []
        else:
            return None
    return (files[0], new, sure and not in_pieces(new)) if len(files) == 1 else None


def in_pieces(texts):
    """Could a later change make a command out of these? What means nothing to a shell cannot start anything there."""
    return len(texts) > 1 and any(re.search(r"[|;&`<>\n]|\$\(", t) for t in texts)


def own_change(code, path):
    """(texts, sure) of code that reads a file, sets some values and writes it again. Not `sure`: see edit_of."""
    code = re.sub(r"\+\s*(?:'\\n'|\"\\n\")", "", code)
    spans = [m.span() for m in STRING.finditer(code)]
    own, texts = plain_path(path), [string_at(code[a:b])[0] or "" for a, b in spans]
    joined = any(not code[a:b].strip() for (_, a), (b, _) in zip(spans, spans[1:]))                      # "cu" "rl", as Python joins them
    reads = [read_by(code, m) for m in READS.finditer(code)]
    others = {plain_path(t) for t in texts if FILE_NAME.fullmatch(t)} - {own}
    new = [t for t, (a, b) in zip(texts, spans) if plain_path(t) != own and t not in NO_TEXT and not re.match(r"\s*\]", code[b:])]              # p["scripts"]
    worked_out = joined or any(HOLE in t for t in texts) or WORKED_OUT.search(STRING.sub('""', code))
    return new, not worked_out and not others and own in reads and set(reads) <= {own, ""} and not in_pieces(new)


def plain_path(path):
    return re.sub(r"^\./", "", path)


def read_by(code, m):
    """The file that a call reads: "" when that is said by the call in it, or when it is a module; None when nobody can say."""
    if m.group(2):
        return "" if READS.match(m.group(1).split(".")[-1] + "('x')") else None                        # json.load(open(…))
    if not m.group(1):
        name = string_at(code, m.end())[0]
        return "" if name in NO_TEXT else plain_path(name or "?")
    named = [string_at(code, a.end())[0] for a in re.finditer(r"(?<![\w$.])%s\s*=(?!=)\s*" % re.escape(m.group(1)), code)]
    if named:
        return plain_path(named[0]) if len(set(named)) == 1 and named[0] else None
    return "" if re.search(r"\bas\s+%s\b" % re.escape(m.group(1)), code) else None                  # with open(…) as f: … json.load(f)
