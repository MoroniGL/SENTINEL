"""What the commands given to vi, ex and ed do besides changing the text: they start programs, and read and write files."""
from __future__ import annotations

import re

from .common import Pattern
from .sed import closed

# Each command, and before a colon the fewest letters that are enough for it. w: it writes this file; o: it opens it to be changed; r: it reads it;
# d: it works in this folder; t: it runs this.
MEANS = {"w": """w:write wq x:xit exi:exit sav:saveas up:update wn:wnext wN:wNext wp:wprevious W f:file mks:mksession mkv:mkvimrc mk:mkexrc mkvie:mkview
mksp:mkspell wv:wviminfo wu:wundo wsh:wshada redi:redir ha:hardcopy""",
         "o": """E e:edit ex vi:visual sp:split vs:vsplit new vne:vnew tabe:tabedit tabnew tabf:tabfind n:next ar:args arge:argedit arga:argadd dr:drop
bad:badd fin:find sf:sfind pe:pedit diffs:diffsplit""",
         "r": "r:read vie:view sv:sview so:source rv:rviminfo cf:cfile cg:cgetfile lf:lfile", "d": "cd chd:chdir lc:lcd lch:lchdir tc:tcd tch:tchdir",
         "t": "te:terminal"}
MEANS = [(letter, short, full or short) for letter, names in MEANS.items() for short, _, full in (name.partition(":") for name in names.split())]
STARTS = Pattern(r"^|[|:\r]|(?i:<(?:cr|bar)>)|\[\[")             # where a command can begin, also in a mapping and behind an event…
IN_STRINGS = Pattern(r"\"|'|" + STARTS.pattern)                     # …and inside exe "…", feedkeys("…"), let @a = "…" or lua vim.cmd("…")
RUNS_STRINGS = Pattern(r"\bexe|feedkeys\(|execute\(|\blet\s+@|setreg\(|command\(|\bvim\.|\bnvim_")
LINES = Pattern(r"(?:[%$.,;+\-\d\s:*]|'[\w<>\[\]]|/(?:\\.|[^/\\\n])*/|\?(?:\\.|[^?\\\n])*\?)*")             # those it is about: 1,$ or % or /x/,'b
# Words before a command that only change how, how often or when it is done.
HOW = Pattern(r"(?:sil\w*|uns\w*|noa\w*|nos\w*|kee\w*|lockm\w*|verb\w*|vert\w*|hor\w*|abo\w*|bel\w*|bot?\w*|top?\w*|lefta\w*|rightb\w*|tab|conf\w*|hid\w*"
              r"|bro\w*|san\w*|deb\w*|leg\w*|vim9\w*|filt\w*!?\s+(?:/[^/\n]{0,200}/|\S+)|(?:arg|buf|win|tab|cf?|lf?)do|foldd\w*|try|finally|else|norm\w*"
              r"|com\w*!?(?:\s+-\S+)*\s+\w+|au\w*!?\s+(?:\w+\s+)??[A-Z]\S+\s+\S+(?:\s+\+\+\w+)*)!?\s+")
FOR_EACH = Pattern(r"(?:g(?:lobal)?!?|v(?:global)?)\s*([^\w\s\"|\\!])")     # g/pattern/command
COMMAND = Pattern(r"([A-Za-z]*)([^\S\n]*)(!?)[^\S\n]*")
CHANGES = Pattern(r"s(?:u\w*|m\w*|no\w*)?(?=([^\w\s|\"\\]))")               # s/old/new/
TYPES = Pattern(r"(?:a(?:ppend)?|i(?:nsert)?|c(?:hange)?)!?\s*")             # what follows is text, up to a line with a dot
PLUS = Pattern(r"(?:\+\S*\s+)*")                                             # ++enc=utf8 +10
WORD = Pattern(r"\s*((?:\\(?!(?i:<cr>))[\s\S]|[^\\\s|<]|<(?!(?i:cr|bar)>)){1,4096})")
SETS = Pattern(r"\b(?:set?|setl\w*|setg\w*|let)\s(?:[^\s|=]+(?:=\S*)?\s+){0,20}?&?(?:[lg]:)?(?:(makeprg|mp|grepprg|gp|equalprg|ep|formatprg|fp|keywordprg|kp|shell"
               r"|sh|cscopeprg|csprg)|verbosefile|vfile|viminfofile|vif)\s*=\s*(\"[^\"\n]*\"|'[^'\n]*'|(?:\\.|[^\s|\\])+)")
LET = Pattern(r"\blet\s+(?:[gslbwtv]:)?([A-Za-z_]\w*)\s*=\s*(\"[^\"\n]*\"|'[^'\n]*')")
MANY, LONGEST = 500, 300_000


def put_together(text):
    """The strings that vim joins, "w " . $HOME . "/x", as one, and whether all variables could be put in."""
    names, done = list(dict.fromkeys(LET.findall(text))), 0
    for name, value in names[:200]:
        used = re.compile(r"(?<=[.(,\s])(?:[gslbwtv]:)?%s\b(?!\s*=)" % name)
        if len(text) + len(used.findall(text)) * len(value) > LONGEST:
            break
        text, done = used.sub(lambda _: value, text), done + 1
    text = re.sub(r"\bvim\.cmd\.(\w{1,30})\s*\(?\s*([\"'])", r"vim.cmd(\2\1 ", text)                                                 # vim.cmd.edit("x")
    text = "\n".join(re.sub(r"'([^'\"\n]*)'", r'"\1"', line) if RUNS_STRINGS.search(line) else line for line in text.split("\n"))
    text = re.sub(r"\b(?:expand|fnameescape|shellescape)\(\s*([\"'])([^\"'\n]*)\1\s*\)", r"\1\2\1", text)
    text = re.sub(r"\$HOME\s*\.{1,2}\s*([\"'])", r"\1~", re.sub(r"([\"'])\s*\.{1,2}\s*\$HOME\b", r"~\1", text))
    text = re.sub(r"([\"'])\s*\.{1,2}\s*\1", "", text)
    text = "\n".join(re.sub(r"\"[ \t]+\"", " ", line) if re.search(r"\bexe", line) else line for line in text.split("\n"))            # exe "w" "x"
    return re.sub(r"\$(?:HOME\b|\{HOME\})", "~", text), done == len(names)


def effects(text):
    """[(letter, value)]: `e` runs this command and `i` hands it the text; `w` writes this file, `o` opens it to be changed, `r` reads it, `d` works in this
    folder; `a` is text that is typed in. A `?` at the end says that there is more."""
    out, typed = {}, None
    text, whole = put_together(text)
    for line in text.split("\n"):
        if typed is not None:
            if line == ".":
                out["a", "\n".join(typed)] = True
                typed = None
            else:
                typed.append(line)
            continue
        if TYPES.fullmatch(line, LINES.match(line).end()):
            typed = []
            continue
        for m in SETS.finditer(line):
            value = m.group(2)
            value = value[1:-1] if value[0] in "\"'" else re.sub(r"\\(.)", r"\1", value)
            out["e" if m.group(1) else "w", value] = True
        starts = IN_STRINGS if RUNS_STRINGS.search(line) else STARTS
        at = starts.search(line)
        while at and len(out) <= MANY:
            pos, found = command(line, at.end(), {"[[": "]]", "'": "'", '"': '"'}.get(at.group(), ""))
            out.update(dict.fromkeys(found))
            at = starts.search(line, pos) if pos <= len(line) else None
    return [*out] + ([("a", "\n".join(typed))] if typed else []) + [("?", "")] * (len(out) > MANY or not whole)


def command(line, begins, quote):
    """(where to go on, what the command does that begins here). Behind a quote it ends at the next one."""
    k = LINES.match(line, begins).end()
    chosen = line[begins:k].strip(" \t:")                    # %!sort hands the lines to sort
    while True:
        m = HOW.match(line, k)
        each = None if m else FOR_EACH.match(line, k)
        if not (m or each):
            break
        start = m.end() if m else closed(line, each.end(), each.group(1), True) + 1
        k = LINES.match(line, start).end()
        chosen = chosen or each or line[start:k].strip(" \t:")
    m = CHANGES.match(line, k)
    if m:                                                    # what it looks for and what it puts in are no commands
        return min(len(line) + 1, closed(line, closed(line, m.end() + 1, m.group(1), True) + 1, m.group(1)) + 1), []
    m = COMMAND.match(line, k)
    name, gap, bang = m.groups()
    letter = next((letter for letter, short, full in MEANS if name.startswith(short) and full.startswith(name)), "") if name else ""
    if bang and (not name or letter == "r" or gap and letter in "wo") or letter == "t":
        end = closed(line, m.end(), quote) if len(quote) == 1 else line.find(quote, m.end()) if quote else -1
        rest = line[PLUS.match(line, m.end()).end():end if end >= 0 else None]
        return begins + 1 if quote else len(line) + 1, [("i" if chosen and not name or letter == "w" else "e", rest)] if rest.strip() else []
    found, at = [], PLUS.match(line, m.end()).end()
    adds = re.compile(r">>?\s*").match(line, at)
    word = WORD.match(line, adds.end() if adds else at) if letter else None
    while word and len(found) < 20:
        value = re.sub(r"\\(.)", r"\1", word.group(1).partition(quote)[0] if quote else word.group(1))
        if value not in ("", "%", "#", "END"):
            found.append(("o" if letter == "w" and adds and adds.group()[:2] == ">>" else letter, value))
        word = None if quote and quote in word.group(1) else WORD.match(line, word.end())
    return max(begins + 1, k), found
