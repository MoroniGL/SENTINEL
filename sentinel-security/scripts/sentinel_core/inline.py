"""Python, JavaScript, Perl and the like. This is not a parser: the text is only
searched for what matters, which is what it would run, fetch, write and delete.

What it finds is judged like the same thing in a shell command. What is hidden
well enough gets through; that is what the operating system's sandbox is for.
"""
from __future__ import annotations

import json
import os
import re
import shlex
from itertools import islice

from . import places
from .common import Pattern, is_within
from .edits import own_change
from .flow import CALL, EITHER, ENOUGH, FILLED, LISTED, NAMED, SAME, STRING, Flow, arguments, split, string_at, values, within
from .sending import ALL_VARIABLES, DECODED, FETCHED, NET, OPENING, Sending
from .programs import PYTHONS, VI, program
from .shell import HOLE, SHELLS, Arg
from .system import secret_name

LONGEST = 4096               # characters in the name of a file; no system opens one that is longer
NO_QUOTES = SHELLS | VI | {"expect", "tclsh", "wish", "emacs"}      # where a file name needs no quotes
JAVASCRIPT = {"node", "nodejs", "bun", "deno", "tsx", "ts-node"}
PYTHON = PYTHONS - {"py"}
BRACKETS = JAVASCRIPT | PYTHON | {"Rscript", "R", "octave", "octave-cli"}                                      # where a call always has brackets
NO_OPENING = Pattern(r"[ \t]+(?=[\w\"'`$@%:&\[{<-])|(?=[\"'])")
DEFINED = Pattern(r"\b(?:def|function|sub|func|fun|fn)\s+$")
# File names. One without a folder counts only in quotes: `item.key` and `process.env` are fields.
PATH = Pattern(r"(?:(?<![\w.@%+~$-])[\w.@%+~-]*)?(?:/[\w.@%+~-]+)+/?|(?<![\w.)\]}?-])\.[A-Za-z][\w.-]+(?![\w.-]|\s*\()")
_NAME = (r"(?:(?<![\w/-])(?!(?:process|meta|vim)\.env\b)[\w-]+\.(?i:pem|key|p12|pfx|env|jks|keystore|kdbx|tfstate)\b"
         r"|(?<![\w/])(?:id_(?:rsa|ed25519|ecdsa|dsa)|credentials\.json)\b)")
NAME = Pattern(_NAME)
QUOTED = Pattern(r"(?<=['\"`])%s(?=['\"`])" % _NAME)
WRITES = Pattern(r"\b(?:write\w*|append\w*|dump|save|rename|replace|copy\w*|move|symlink|unlink|truncate|chmod|remove)\b"
                    r"|['\"][rb]*[wa]\+?b?['\"]|(?<![=-])>(?!=)")
# --- every environment variable at once, and not one of them by its name
_WHOLE = r"(?!\s*(?:\??\.|\[))"
ENVIRONMENT = Pattern(
    r"%ENV\b|\$_ENV\b(?!\s*\[)|\b(?:process(?:\??\.env\b|\[['\"`]env['\"`]\])" + _WHOLE + r"|Bun\.env\b" + _WHOLE +
    r"|Deno\.env\.toObject\b|get_?env\(\s*\)|os\.Environ\(\s*\)|env::vars(?:_os)?\(\s*\)|(?<!\bin )os\.environb?\b(?=\s*(?:[,)}\]|;\n]|$))|os\.environb?\.(?:copy|items|values)\b"
    r"|ENV\.(?:to_h|to_a|inspect|map|each\w*|select)\b|(?<![$%.])ENV\b(?=\s*(?:[),;\n]|$)))")
ENV_NAMES = Pattern(r"\{[^{}]{0,200}\benv\b(?:\s*(?::|\bas\b)\s*(\w+))?[^{}]{0,200}\}\s*"
                       r"(?:=\s*(?:process\b(?!\s*\.)|require\(\s*['\"](?:node:)?process['\"]\s*\))|from\s*['\"](?:node:)?process['\"])"
                       r"|\bfrom\s+os\s+import\b[^\n]{0,200}?\benviron\b(?:\s+as\s+(\w+))?")
# Only the names of all variables, for which the value of each may be looked up then.
ENV_LISTED = Pattern(r"\b(?:Object\.keys|len|list|sorted|set)\(\s*(?:process\.env|os\.environ)\s*\)|\bkeys\s+%ENV\b"
                        r"|\bfor\b[^\n]{0,100}\bin\s+(?:os\.environ|process\.env)\b(?!\.)")
ENV_EACH = Pattern(ENVIRONMENT.pattern + r"|\b(?:os\.environ|process\.env)\[\s*[A-Za-z_]\w*\s*\]|\$ENV\{\s*\$")
PRINTS = Pattern(r"\b(?:console|log\w*)\.\w+|(?<![\w.$])(?:pprint\.)?(?:e?print(?:ln)?!|(?:print\w*|pprint|puts|pp|echo|say|var_dump|var_export)\b)"
                    r"|\bp\b(?=\s*\(?ENV\b)|\bstdout\.(?:write|puts|print)\b"
                    r"|\bfmt\.F?print\w*|\bSystem\.(?:out|err)\.print\w*|\bIO\.(?:puts|inspect|write)\b", re.I)
# One environment variable by its name…
ONE_VARIABLE = Pattern(
    r"""(?:\b(?:process\??|vim)\.env(?:\??\.|\[\s*['"`])|\bmeta\.env\.|\bos\.environb?(?:\.get\(\s*|\[\s*)[rub]?['"]|\b[gG]etenv\(\s*["'`]"""
    r"""|(?<![\w$])ENV(?:\.fetch\(\s*|\[\s*)['"]|\$ENV\{\s*['"]?|\$_(?:ENV|SERVER)\[\s*['"]|\bENVIRON\[\s*["']|\$ENV\.|(?<![\w.$])env\."""
    r"""|\bDeno\.env\.get\(\s*["'`]|\b(?:LookupEnv|get_env|fetch_env!?|env::var(?:_os)?)\(\s*["']|\bBun\.env\.)([A-Za-z_]\w{0,80})(?:["'`]\s*(?:,[^()\n]{0,60})?)?[\])}]?""")
# …of which only a part is shown, how long it is, or whether there is one.
TESTS_IT = Pattern(r"(?:!|\b(?:bool|len|Boolean|isset|empty|strlen|length|defined|exists|typeof|type|sha\w{0,20}|md5\w{0,20}|hash\w{0,20})\s*\(?\s*|\b(?:if|unless)[\s(]+)(?:\w+\.)?\Z")
TESTED = Pattern(r"\s*\)?\s*(?:\?(?![?.])|\??\.(?:(?:length|size|starts\w+|slice|substr\w*|includes)\b|(?:empty|nil|present|blank)\?)|[=!]==?|=(?!=)"
                    r"|(?:is|and|not|in)\b|&&|\[)")
# What a call gives back is something else than what it was given, unless it only writes the same text in another way.
_OTHER = (r"(?<![\w$])(?!(?:str|repr|format|dumps|stringify|String|Buffer|from|encode|decode|b64encode|btoa|toString|strip|trim|lower|upper|to\w{2}erCase"
          r"|replace|join|concat|list|dict|tuple|set|sorted|reversed|bytes|bytearray|quote\w*|urlencode|hexlify|escape|encodeURI(?:Component)?|sprintf|inspect|to_s"
          r"|Array|Map|Object|assign|entries|Path\w*|URL\w*|URI|Headers|StringIO|BytesIO|SimpleNamespace|require%s)\s*\()[A-Za-z_$][\w$]*\s*\(")
GIVES_OTHER = Pattern(_OTHER % "")
# The client that is made with a key sends it along with every request.
SENDS_OTHER = Pattern(_OTHER % r"|(?:Async)?Client(?:Session)?|Session|create|extend")
OF_THE_ANSWER = Pattern(r"[\s)]*(?:\??\.\s*[A-Za-z_]|\[\s*[\"'\w])")
# --- functions that start a program. In JavaScript, `pattern.exec(text)` is a regular expression at work.
STARTS = Pattern(r"(?<!-)\b(?:os\.system|system(?:2|list)?|job_?start|term(?:_start|open)|sh|popen\w*|Popen|ProcessBuilder|syscall\.Exec|subprocess\.\w+"
                    r"|create_subprocess_\w+|run(?:-program)?|call|check_output|check_call"
                    r"|exec(?!ut(?:e|or)(?:many|script|_?sql|_?query)?\b)\w*|os\.execute|pcntl_exec|spawn\w*|shell_exec|passthru|proc_open|shell(?!-)|os:cmd|Sys\.command|callCommand|spawnCommand|execShellCmd"
                    r"|getoutput|getstatusoutput|capture(?:2e?|3|x)?|Command(?:Context|::new)?|System\.cmd|syscall|posix_spawn\w*|doShellScript|doScript"
                    r"|shell-command(?:-to-string)?|e?syscmd)\b")
# (sh "rm" "-rf" "x") names the program and each of its words for itself.
LISPS = {"clojure", "clj", "bb", "guile", "racket", "sbcl", "emacs"}
LISP_CALL = Pattern(r"""\((?:[\w.-]{1,60}[/:]{1,2})?(?:sh|shell|system\*?|process|call-process|start-process|run-program)\s+'?\(?(?:list\s+)?((?:"(?:[^"\\]|\\.){0,300}"\s*(?:nil\s+)*){2,40})""")
OWN_MODULES = Pattern(r"\bsentinel_core\b")
STARTERS = Pattern(r"child_process|childProcess|getRuntime|shelljs|\bexeca\b|\b(?:Kernel|Process|Open3)\.exec\b")
# Some of these under another name: from os import system as go, const {execSync: go} = …, go = os.system.
_PROGRAM = r"(system|[pP]open|run|call|check_output|check_call|getoutput|exec(?:File)?(?:Sync)?|spawn(?:Sync)?|eval|rmtree|rmSync)"
RENAMED = Pattern(r"\b%s(?:\s+as\s+|\s*:\s*)(\w+)"
                     r"|(?<![\w.])(\w+)\s*=\s*(?:[^\s=;]{0,90}[.(])?%s(?=\)?\s*(?:[;\n]|\Z))" % (_PROGRAM, _PROGRAM))
TAGGED = Pattern(r"(?:^|[\s(=;{,\[:.])\$\Z")                                                              # zx and Bun: $`x`
# One that is handed to another function, with its arguments after it: Thread(target=os.system, args=(…)), pool.map(os.system, […]).
PASSED = Pattern(r"(\bi?map\w*\(\s*)?\b(?:os\.(?:system|popen)|subprocess\.(?:run|call|check_\w+|Popen|getoutput))\s*,\s*")
QX = Pattern(r"(?:%x|\bqx)\s*(?:[({\[]|([/|!~])(.*?)\1)", re.S)                                              # perl and ruby: qx(x), %x{x}
FIRST = Pattern(r"\s*(?:args|cmd|command|path|file)\s*=(?!=)")
PIPED = Pattern(r"\|.*|.*\|", re.S)
APPLESCRIPT = Pattern(r"\bdo\s+(?:shell\s+)?script\b\s*\(?", re.I)
_DOUBLE = r"((?<!\\)\"[^\"\\]*(?:\\.[^\"\\]*)*\")"
PIPES = Pattern(r"\|&?\s*%s|%s\s*\|&?\s*getline" % (_DOUBLE, _DOUBLE), re.S)                                 # awk: print | "x", "x" | getline
# What hands on the text that it is given, and a name with all that it holds.
HANDS_ON = Pattern(r"\s*(?:(?:shlex\.)?(?:split|join)|str|list|tuple|(?:textwrap\.)?dedent|String|(?:pathlib\.)?Path|glob(?:\.glob|Sync)?"
                      r"|(?:os\.)?path\.(?:abspath|expanduser|realpath|normpath|resolve|normalize))\s*\(|\s*(?:glob\s+(?=['\"])|String\.raw(?=`))")
HOLDS = Pattern(r"\s*(?:(['\"])(?P<before>[^'\"]*)\1\.join\(\s*)?[$@]?(?P<name>[A-Za-z_]\w*)\s*"
                   r"(?:\)|\.%s\([^()]*\)|\.join\(\s*(?:(['\"])(?P<after>[^'\"]*)\4)?\s*\))?\s*" % SAME.pattern)
COMMA = Pattern(",")
APART = Pattern(r"[;&|]|\\n")                                  # " && ".join(cmds): each of them is a command
TEMPORARY = Pattern(r"\s*(?:await\s+)?(?:[\w.]+\.)?(?:mkdtemp(?:Sync)?|mktmpdir|MkdirTemp|TempDir|createTempDir(?:ectory)?|makeTempDir(?:Sync)?|mktempdir)\b"
                       r"\s*(?:\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\s*)?(?:\.to(?:File|String)\(\)\s*)?")
# What adds more words to such a command: Command::new("rm").arg("-rf"), new ProcessBuilder().command("rm", "-rf").
MORE_WORDS = Pattern(r"\s*\.\s*(?:args?|command)\s*\(")
# The program of a command that the code puts together. From an unknown bin folder its name is enough. Nearly every script has one
# in a name, or [sys.executable, script], so this is not asked about, but what follows it is a command as well when it is `sudo`.
TOOL = Pattern(r"(\A\s*|[;&|\n(][ \t]*)('?)%s[^\s'%s;&|]*\bbin/(?=[\w.])" % (HOLE, HOLE))
WRAPS = Pattern(r"(\A\s*|[;&|\n(][ \t]*)'?%s+'?(?=[ \t]+[A-Za-z][\w.-]*(?:\s|\Z))" % HOLE)
SCRIPT = Pattern(r"\A'?(?:python[\d.]*|node|ruby|perl|php|(?:ba|z|da)?sh)'?(?: -[\w=-]+)* '%s+'(?= |\Z)" % HOLE)
UNKNOWN = Pattern(r"(\A\s*|[;&|\n(][ \t]*)'?%s+'?(?=[\s;&|<>)]|\Z)" % HOLE)
# --- where code comes from that nobody has read…
HIDDEN = Pattern("%s|%s" % (FETCHED, DECODED))
# …and what a program reads on its input.
FED = Pattern(HIDDEN.pattern + r"|stdin|STDIN|\binput\s*\(|readFileSync\s*\(\s*0|/dev/fd/0|\bgets\b|<>|\bARGF\b")
# …and what runs a text as code, or as a command. In Perl, eval {…} only catches errors.
EVALS = Pattern(r"(?<![\w.$])(?:exec|eval(?!\s*\{)|execfile|compile(?=\s*\()|new\s+Function|Function"
                   r"|assert(?=\s*\(\s*(?:\$|base64_|file_get_|gz|str_))|create_function|instance_eval|class_eval|load|loadstring)\b")
SINK = Pattern(EVALS.pattern + r"|\b(?:vm\.\w*[rR]unIn\w+|pickle\.loads?|marshal\.loads?|os\.system|os\.popen|subprocess\.\w+"
                                  r"|execSync|execFileSync|spawnSync|spawn|shell_exec|passthru|system|popen|Popen)\b")
HANDED = Pattern(r"\.then\(\s*(?:eval|exec|Function)\s*\)|\bmap\(\s*(?:eval|exec)\b")
# --- what it deletes and writes. The path is the first or the second argument.
DELETE_TREE = Pattern(r"\b(?:rmtree|rmSync|removeSync|emptyDir(?:Sync)?|rm_rf!(?=\()|rm_rf|rm_r|remove_entry_secure|remove_tree|rimraf"
                         r"|RemoveAll|removeItem(?=\(\s*at)|(?:delete|clean)Directory|delete(?=\([^\n]{1,300}?,\s*['\"]rf['\"]\s*\))"
                         r"|removedirs|remove_dir|delete-directory(?:-tree)?|(?:fs|promises)\.rm(?:dir)?|rmdirSync"
                         r"|Deno\.remove(?:Sync)?)(?:\b|(?<=!))|\brm\b(?=\((?:[^()]*\brecursive\b|\s*['\"]-\w*[rR]))")
DELETE_ONE = Pattern(r"\b(?:os\.(?:remove|unlink|Remove)|Files\.delete(?:IfExists)?|unlinkSync|fs\.unlink|File\.(?:delete|unlink)|FileUtils\.rm|unlink)\b")
OPENS = Pattern(r"\b(?:f?open(?:Sync)?|os\.OpenFile|(?:File|IO)\.new)\b")
MODE = Pattern(r"[rbtU]*[wax][rbtx+]*(?::.*)?|r[bt]?\+[bt]?")
FLAGS = Pattern(r"\bO_(?:WRONLY|RDWR|CREAT|APPEND|TRUNC)\b")                                                # os.open("x", os.O_WRONLY)
REDIRECTED = Pattern(r"\s*\+?>{1,2}(?::\S+)?\s*(.*)", re.S)                  # perl: open(F, ">x") and open(F, ">", "x")
WRITE_FIRST = Pattern(r"\b(?:(?:writeFile|appendFile|createWriteStream|outputFile|writeJson|truncate)\w*|(?:File|IO)\.(?:bin)?write(?:!(?=\())?"
                         r"|(?:os|ioutil)\.WriteFile|os\.Create|Files\.(?:write\w*|newBufferedWriter)|FileWriter|FileOutputStream|PrintWriter|createFile|write(?=\(\s*toFile)"
                         r"|file_put_contents|Deno\.writeTextFile\w*|Bun\.write|extractall)(?:\b|(?<=!))")
WRITE_SECOND = Pattern(r"\b(?:shutil\.(?:copy\w*|move)|os\.(?:rename|replace)|(?:copyFile|rename|cp)(?:Sync)?"
                          r"|unpack_archive|urlretrieve|writefile|FileUtils\.(?:cp|mv|install)\w*)\b")
LINKED = Pattern(r"\b(?:os\.(?:sym)?link|symlink(?:Sync)?|FileUtils\.ln\w*)\b")
RELOCATES = Pattern(r"\b(?:shutil\.(?:move|copytree)|os\.(?:rename|replace)|(?:rename|cp)(?:Sync)?|FileUtils\.(?:mv|cp_r))\b")
UNLINKS = Pattern(r"\.(?:unlink|rmdir)\s*\(")
DELETES_ALL = Pattern(r"\.deleteRecursively\s*\(")
LONG_TEXT = Pattern(r"\[(=*)\[")                    # [[text]] and [=[text]=] in Lua
VIM_HOME = Pattern(r"(?<=[\[(,=.\s])\$HOME\b(?=\s*(?:[\]),.|]|$))", re.M)
TOUCHES = Pattern(r"\.(?:(?:write|append)(?:_?[tT]ext|_?[bB]ytes)\s*\(|createNewFile\s*\(|touch\s*\(|open\s*\(\s*(?:mode\s*=\s*)?['\"][rb]*[wax+])")
AWK_PRINTS, AWK_WRITES = Pattern(r"\bprintf?\b"), Pattern(r">{1,2}\s*" + _DOUBLE, re.S)


# How a file finds itself and the folder it lies in.
OWN_NAME = Pattern(r"(?<![\w.{$])(?:__file__|__filename|import\.meta\.filename|(?:url\.)?fileURLToPath\(\s*import\.meta\.url\s*\))(?!\s*=(?!=))")
OWN_FOLDER = Pattern(r"(?<![\w.{$])(?:__dirname|import\.meta\.dirname)\b(?!\s*=(?!=))")
ABOVE = Pattern(r"(?<![\w.])(?:(?:os\.)?path\.)?(dirname|abspath|realpath)\(\s*(\"[^\"\n]*\")\s*\)"
                r"|(?<![\w.])(?:pathlib\.)?Path\(\s*(\"[^\"\n]*\")\s*\)(?:\.(?:resolve|absolute)\(\))?\.parent(?:s\[(\d)\]|\b)")


def long_texts(text):
    """The same code with "text" for each [[text]] of Lua."""
    kept, last, none = [], 0, set()
    for m in LONG_TEXT.finditer(text):
        end = "]%s]" % m.group(1)
        if m.start() >= last and end not in none:
            to = text.find(end, m.end())
            if to < 0:
                none.add(end)
            else:
                kept += [text[last:m.start()], json.dumps(text[m.end():to])]
                last = to + len(end)
    return "".join(kept) + text[last:]


def prepared(text):
    """The code with the usual names for what starts a program, whatever names it gives to them."""
    renamed = {m.group(2) or m.group(3): m.group(1) or m.group(4) for m in RENAMED.finditer(text)}
    if renamed:
        text = CALL.sub(lambda m: renamed.get(m.group(1), m.group(1)) + "(", text)
    return re.sub(r"\.(?=exec\b)", " ", text) if STARTERS.search(text) else text          # else `x.exec("…")` is a pattern at work


def at_its_place(text, path):
    """Code in which a file finds its own folder, with that folder written out: Path(__file__).resolve().parent, join(__dirname, "..")."""
    def above(m):
        folder = json.loads(m.group(2) or m.group(3))
        for _ in range(int(m.group(4) or 0) + 1 if m.group(3) else m.group(1) == "dirname"):
            folder = os.path.dirname(folder)
        return json.dumps(folder) if m.group(2) else "Path(%s)" % json.dumps(folder)
    text = OWN_FOLDER.sub(lambda _: json.dumps(os.path.dirname(path)), OWN_NAME.sub(lambda _: json.dumps(path), text))
    for _ in range(5):
        text = ABOVE.sub(above, text)
    return text


class Inline(Sending):
    """Part of Rules: the text that an interpreter would run."""

    work = 0                                   # what went into this so far

    def code(self, text, depth=0, language="", fed=False):
        """`fed`: its input is a download, or something decoded a moment ago."""
        file, self.file = self.file, None
        if self.too_much(text, depth):
            return
        text = at_its_place(text, file) if file else text
        if language in VI or language.startswith("lua"):
            text = VIM_HOME.sub('"~"', long_texts(text))
        text = prepared(text)
        flow = Flow(text)
        self.names_files(flow, language)
        self.makes_links(flow, language)
        self.connects(flow, language, self.all_variables(text, language), self.secret_variables(flow))
        self.one_variable(text, language)
        self.runs_hidden_text(flow, language, fed)
        fetches = HIDDEN.search(text)                # then what it writes comes first: to run that would run something nobody has read
        if fetches:
            self.writes(flow, language)
        for command in dict.fromkeys(self.commands_in(flow, language)):
            if command.strip(HOLE + "' \n"):
                self.shell(command, depth + 1)
        for _, parts in self.calls(EVALS, text, language):            # exec("import os\\nos.system(…)")
            for inner in [v for part in parts if "\\" in text[slice(*part)] for v in flow.values(*part)]:
                self.code(inner, depth + 1, language)
        self.deletes(flow, language)
        if not fetches:
            self.writes(flow, language)
        self.work += flow.work
        if self.work > ENOUGH:
            self.stops_reading("This code has more calls, files and commands than SENTINEL looks at")
        self.installs(text)

    def spent(self, work=150):
        """Is this enough? What is not looked at then is asked about at the end of code()."""
        self.work += work
        return self.work > ENOUGH

    def arguments(self, text, start, bracket=True):
        """flow.arguments(), as long as this is not too much work."""
        parts = [(start, start)] if self.spent() else arguments(text, start, bracket)
        self.work += parts[-1][1] - start
        return parts

    def calls(self, pattern, text, language="python"):
        """The calls of these functions, each with where its arguments begin and end."""
        for m in pattern.finditer(text):
            begins = opening = OPENING.match(text, m.end())
            if not opening and language not in BRACKETS:
                quote = text[max(0, m.start() - 1):m.start()]
                quoted = quote in ("'", '"') and text.startswith(quote, m.end())       # "run" in quotes calls nothing
                begins = None if quoted else NO_OPENING.match(text, m.end())
            if begins and not DEFINED.search(text, max(0, m.start() - 20), m.start()):
                yield m, self.arguments(text, begins.end(), bool(opening))

    def names_files(self, flow, language):
        """The files that the code names, whatever it does with them."""
        text = flow.text
        found = PATH.findall(text)
        for begin, end in flow.paths():
            if self.spent(30 + 3 * (end - begin)):
                break
            found += [path for path in flow.values(begin, end) if path.strip(HOLE + "/ ")]
        if language in NO_QUOTES:
            found += NAME.findall(text)
        else:                                        # in a string, but not in the ${…} of one, nor in a text of several lines
            strings = "\n".join(s for s in STRING.findall(text) if not s.startswith(("'''", '"""')))
            found += QUOTED.findall(text) + NAME.findall(FILLED.sub(HOLE, FILLED.sub(HOLE, strings)))
        if any(cwd and not is_within(cwd, self.ctx.project) for cwd in self.at):               # in ~/.aws, `credentials` alone names the file
            found += [s[1:-1] for s in STRING.findall(text) if len(s) < 80]
        writes = WRITES.search(text)
        for name in dict.fromkeys(name for name in found if len(name) <= LONGEST and not name.startswith("/dev/fd/")):
            if self.spent():
                break
            for p in self.meant(name):
                if self.is_guard(p):
                    self.add("deny", "self-tamper", "This code touches SENTINEL's own files. The agent it guards may not change them")
                kind = places.secret_kind(p, self.ctx.policy)
                if kind:
                    self.secret(kind, p)
                if writes and (places.STARTUP.search(p) or places.is_settings(p) and p.endswith(("json", "config"))):
                    self.write_path(p, text)
        if OWN_MODULES.search(text):
            self.add("deny", "self-tamper", "This code uses SENTINEL's own modules, and with those it could change what is enforced")

    def all_variables(self, text, language):
        """The places where the code uses every environment variable at once. A program that it starts may have them. Printing them is
        judged like `env`; connects() sees to what is sent."""
        if not re.search("env|ENV|Env", text):
            return []
        names = {next(filter(None, m.groups()), "environ" if "environ" in m.group(0) else "env") for m in ENV_NAMES.finditer(text)}
        listed = ENV_LISTED.search(text)
        if not (names or listed or ENVIRONMENT.search(text)):
            return []
        text = ENV_LISTED.sub(blank, self.without_programs(text))
        found = Flow(text).uses(ENV_EACH if listed else ENVIRONMENT, names, whole=True)
        shown = found and re.fullmatch(r"\s*(?:[\w.]+\(\s*)*", text[:found[0]])              # node -p process.env
        if shown or any(within(found, parts[0][0], parts[-1][1]) for _, parts in self.calls(PRINTS, text, language)):
            self.secrets_read.append(ALL_VARIABLES)
            self.ask_command("env-dump", "This code prints every environment variable, secrets included",
                             "Ask for the one variable that is needed, or list only the names.")
        return found

    def secret_variables(self, flow):
        """The places where the code uses a variable that is a secret by its name, or a name that holds it."""
        text = flow.text
        found = [(m.start(), "") for m in islice(ONE_VARIABLE.finditer(text), 40) if secret_name(m.group(1)) and not TESTED.match(text, m.end())
                 and not TESTS_IT.search(text, max(0, m.start() - 40), m.start())] if re.search("env|ENV", text) else []
        return sorted(at for at, _ in flow.trace(found, SENDS_OTHER)) if found else []

    def one_variable(self, text, language):
        """Variables that the code prints by their name: `echo $API_KEY` in another language."""
        found = list(islice(ONE_VARIABLE.finditer(text), 40)) if re.search("env|ENV", text) else []
        shows = [(begin, end) for _, parts in self.calls(PRINTS, text, language) for begin, end in (parts[0][:1] + parts[-1][1:],)] if found else []
        flow = Flow(text) if shows else None
        others = {m.end() - 1 for m in GIVES_OTHER.finditer(text)} if shows else ()

        def answered(at, begin, last):               # print(Client(KEY).models.list()) shows an answer, not the key
            around = flow.opening(at)
            while around is not None and around >= begin:
                if around in others and around in flow.closed and OF_THE_ANSWER.match(text[:last], flow.closed[around] + 1):
                    return True
                around = flow.opening(around)
            return False
        for name in dict.fromkeys(m.group(1) for m in found):
            ends = {m.start(): m.end() for m in found if m.group(1) == name}
            for at, _ in flow.trace([(at, name) for at in ends], GIVES_OTHER) if flow else [(at, name) for at in ends]:            # client = Client(key), and print(client.answer())
                end = ends.get(at) or at + len(re.match(r"\w*", text[at:at + 99]).group())
                alone = at in ends and re.fullmatch(r"\s*(?:[\w.]+\(\s*)*", text[:at]) and language in JAVASCRIPT                 # node -p process.env.X
                if (alone or any(begin <= at < last and not answered(at, begin, last) for begin, last in shows)) and not TESTS_IT.search(text, max(0, at - 40), at) and not TESTED.match(text, end):
                    self.shows_variables([name], "This code")
                    break

    def without_programs(self, text):
        """The same text, with spaces for what is handed to the programs that it starts."""
        kept, last = [], 0
        for _, parts in self.calls(STARTS, text):
            begin, end = parts[0][0], parts[-1][1]
            if begin >= last and not NET.search(text, begin, end):
                kept += [text[last:begin], " " * (end - begin)]
                last = end
        return "".join(kept) + text[last:]

    def runs_hidden_text(self, flow, language, fed=False):
        """exec(download()) and eval(decode()): the code only exists when it runs."""
        hidden, text = FED if fed else HIDDEN, flow.text
        if not hidden.search(text):
            return
        given = flow.gives[1] if ".then" in text and re.search(FETCHED, text) else []
        found = flow.uses(hidden, {name for _, names, _ in given for name in names})
        if HANDED.search(text) or any(within(found, parts[0][0], parts[-1][1]) for _, parts in self.calls(SINK, text, language)):
            self.add("deny", "remote-exec", "This code runs text that it downloads or decodes, and nobody sees it first",
                     fix="Save the text to a file and read it first.")

    def commands_in(self, flow, language):
        """The shell commands that a piece of code would start."""
        text, seen = flow.text, set()
        for m, parts in self.calls(STARTS, text, language):
            more = MORE_WORDS.match(text, parts[-1][1] + 1)
            while more:
                parts = [part for part in parts if text[slice(*part)].strip()] + self.arguments(text, more.end())
                more = MORE_WORDS.match(text, parts[-1][1] + 1)
            before, call = text[max(0, m.start() - 3):m.start()], (m.group(0), text[parts[0][0]:parts[-1][1]])
            if m.group(0) == "exec" and before.endswith(".") or m.group(0) == "call" and language not in PYTHON | {""} or call in seen:
                continue                                              # pattern.exec("text"), database.exec("select …"), f.call(this)
            seen.add(call)
            twice = before == "os." and re.match("exec|spawn", m.group(0))                  # execvp("rm", ["rm", "-rf", "x"]) names it twice
            if twice and m.group(0).startswith("spawn"):
                parts = parts[1:] or parts
            named = first(text, parts)
            for span in self.held(flow, *named):
                yield from self.command_lines(flow, [span] + [part for part in parts if part != named], twice)
        for m in PASSED.finditer(text):
            for span in self.held(flow, *self.arguments(text, m.end())[0], bool(m.group(1))):
                yield from self.command_lines(flow, [span], False)
        yield from self.quoted_commands(flow, language)

    def command_lines(self, flow, parts, twice):
        """The command that these arguments make, or one for each alternative in them: ["sh", "-c", x or "ls"]."""
        last, nth = None, 0
        while not self.spent(150 + sum(end - begin for begin, end in parts)):
            line = command_line(flow, parts, twice, nth)
            if line == last:
                break
            yield line
            last, nth = line, nth + 1
            if not any(EITHER.search(flow.text, *part) for part in parts):
                break

    def held(self, flow, begin, end, each=False):
        """What this argument may be: either side of `a if x else b`, what a name was given, and after `for cmd in cmds` each of these
        for itself. A name that may be something else as well stands for itself too."""
        text, named = flow.text, NAMED.match(flow.text, begin, end)
        todo, seen, told = [(named.end() if named else begin, end, each)], set(), set()
        for start, stop, each in todo:                                 # it grows on the way
            for begin, end in split(EITHER, text, start, stop):
                holds, hands_on = HOLDS.fullmatch(text, begin, end), HANDS_ON.match(text, begin, end)
                name = holds.group("name") if holds else ""
                given = [*flow.assigned.get(name, ()), *flow.handed(name, begin)]
                if self.spent(30 + end - begin + len(given)):
                    return
                if not text[begin:end].strip():
                    continue
                apart = each or holds and bool(APART.search(holds.group("before") or holds.group("after") or ""))
                given = [(*value, last or apart) for *value, last in given]
                listed = LISTED.match(text, begin, end) if each and not text[begin:end].lstrip().startswith("%w") else None
                opened = listed or hands_on
                if opened:
                    inner = self.arguments(text, opened.end(), opened.group(0)[-1] in "([")
                else:                                                  # for x in "a", "b":
                    inner = split(COMMA, text, begin, end) if each else []
                    listed = len(inner) > 1
                if listed or opened and not [v for part in inner[1:] for v in values(text[slice(*part)])]:
                    given = [(*part, each and not listed) for part in inner]
                    given += [(*added, not one) for *added, one in flow.added.get(begin, ()) if listed]
                elif (not given or name not in flow.known) and (begin in flow.added or text[begin:end] not in told):
                    told.add(text[begin:end])
                    yield begin, end
                todo += [value for value in given if value not in seen]
                seen.update(given)

    def texts(self, flow, begin, end):
        """The strings that this argument may be. A new temporary folder is none of them: whatever happens in it does no harm."""
        for span in self.held(flow, begin, end):
            if not TEMPORARY.fullmatch(flow.text, *span):
                yield from flow.values(*span)

    def quoted_commands(self, flow, language):
        """Some languages need no function for it: `x`, %x(x), open(F, "x |"), print | "x" and do shell script "x"."""
        text = flow.text
        for _, parts in self.calls(OPENS, text, language) if language in ("ruby", "perl") else ():
            words = [word.strip() for part in parts for word in flow.values(*part)]
            yield from (" ".join(words[n:]).lstrip("-|").rstrip("|") for n, word in enumerate(words) if PIPED.fullmatch(word))
        if language in ("ruby", "jruby", "perl", "php", "julia") or language in JAVASCRIPT and "$`" in text:
            text = re.sub(r"(?m)^[ \t]*#.*", "", text)                    # comments like to put names in `…`
            yield from (string_at(m.group(0))[0] for m in STRING.finditer(text) if m.group(0)[0] == "`"
                        and (language not in JAVASCRIPT or TAGGED.search(text, max(0, m.start() - 2), m.start())))
        end = 0
        for m in QX.finditer(text) if language in ("ruby", "perl") else ():
            if m.start() >= end:                                       # one inside another is only text
                end = m.end() if m.group(1) else self.arguments(text, m.end())[-1][1]
                yield FILLED.sub(HOLE, m.group(2) or text[m.end():end])
        for m in PIPES.finditer(text) if language == "awk" else ():
            command, begins = string_at(m.group(1) or m.group(2))[0], text.rfind("print", 0, m.start())
            yield command
            if m.group(1) and begins >= 0 and program(command.split(" ")[0]) in SHELLS:                  # print "rm x" | "sh": what it prints is the command
                yield printed_by(text[begins:m.start()])
        for m in LISP_CALL.finditer(text) if language in LISPS else ():
            yield " ".join(string_at(word.group())[0] for word in STRING.finditer(m.group(1)))
        if language == "osascript":
            yield from (x for m in APPLESCRIPT.finditer(text) for x in values(text[m.end():self.arguments(text, m.end(), False)[0][1]]))

    def deletes(self, flow, language):
        """Judges what this code deletes, like `rm`."""
        text, here = flow.text, self.at
        for _, parts in self.calls(DELETE_TREE, text, language):
            flags = "".join(flow.values(*parts[0])).startswith("-")                          # shelljs: rm("-rf", "x", "y")
            for value in [v for part in (parts[1:] if flags else [first(text, parts)]) for v in self.texts(flow, *part)]:
                if value.strip(HOLE):
                    self.removal(Arg(value, HOLE in value, "*" in value), True, here)
                else:
                    self.add("ask", "destroy", "This code deletes a folder that is only known when it runs")
        for value in self.pathlib(flow, DELETES_ALL):
            self.removal(Arg(value, HOLE in value, "*" in value), True, here)
        single = [v for _, parts in self.calls(DELETE_ONE, text, language) for v in self.texts(flow, *first(text, parts))]
        for value in single + list(self.pathlib(flow, UNLINKS)):
            self.removal(Arg(value, HOLE in value, "*" in value), "*" in value, here)

    def pathlib(self, flow, how):
        """x in each Path("x").unlink(), (Path("x") / y).unlink() and x.unlink(), or whatever `how` stands for."""
        for m in how.finditer(flow.text):
            yield from self.texts(flow, flow.before(m.start()), m.start())

    def writes(self, flow, language):
        """Judges the files that this code writes."""
        for path in dict.fromkeys(self.written(flow, language)):
            if self.spent():
                break
            if path.strip(HOLE + " ") and "://" not in path and not path.startswith("&") and not self.device(path):
                for p in self.meant(path.strip()):
                    self.write_path(p)
                    new, sure = own_change(flow.text, path.strip())
                    self.edits[p] = self.edits.get(p, []) + new
                    if sure and p not in self.drafts:
                        self.made_from[p] = {p}
                    self.drafts.setdefault(p, None)
                    self.by_code.add(p)

    def makes_links(self, flow, language):
        """os.symlink("/", "x"): what goes through x later in the same command reaches the other place."""
        for _, parts in self.calls(LINKED, flow.text, language):
            for t, name in zip(self.texts(flow, *parts[0]), self.texts(flow, *parts[1]) if len(parts) > 1 else ()):
                name = self.absolute(name)
                self.write_path(name)
                self.link(name, t)
        for _, parts in self.calls(RELOCATES, flow.text, language):
            old, new = [list(self.texts(flow, *part)) for part in parts[:2]] if len(parts) > 1 else ((), ())
            if old and new:
                self.note_moves([(Arg(old), Arg(new))], [cwd or self.ctx.cwd for cwd in self.at], True)

    def written(self, flow, language):
        """The files that this code opens to write, or names in a call that writes, copies or moves."""
        text = flow.text
        for _, parts in self.calls(OPENS, text, language):
            for n, mode in enumerate([" ".join(flow.values(*part)) for part in parts[:3]]):
                redirected = REDIRECTED.fullmatch(mode)
                if redirected and redirected.group(1):
                    yield redirected.group(1)
                elif redirected and parts[n + 1:] or MODE.fullmatch(mode) and len(parts) > 1 or FLAGS.search(text, *parts[n]):
                    yield from self.texts(flow, *(parts[n + 1] if redirected else first(text, parts)))
        for nth, pattern in enumerate((WRITE_FIRST, WRITE_SECOND)):
            for _, parts in self.calls(pattern, text, language):
                yield from self.texts(flow, *(parts[nth:nth + 1] or [first(text, parts)])[0])                      # Path("x").rename("y")
        yield from self.pathlib(flow, TOUCHES)
        prints = AWK_PRINTS.search(text) if language == "awk" else None
        if prints:
            yield from (string_at(m.group(1))[0] for m in AWK_WRITES.finditer(text, prints.end()))


def printed_by(statement):
    """The text that a print of awk writes, with … for what is not written out in it."""
    out, end = "", re.match(r"printf?\s*\(?", statement).end()
    for m in STRING.finditer(statement, end):
        out += " " * ("," in statement[end:m.start()]) + HOLE * bool(statement[end:m.start()].strip(" \t,()")) + string_at(m.group())[0]
        end = m.end()
    return re.sub(r"%[-\d.]*[a-z]", HOLE, out) + HOLE * bool(statement[end:].strip(" \t,()"))


def first(text, parts):
    """The first argument, or the one that is named so: rmtree(ignore_errors=True, path="x")."""
    return next((part for part in parts if FIRST.match(text, *part)), parts[0])


def command_line(flow, parts, twice, nth):
    """The command that the arguments of such a call make: "rm -rf x", or "rm" and ["-rf", "x"]."""
    words = flow.values(*parts[0], nth)
    if words and re.search(r"\s", words[0].strip()):                  # the name of a program has no spaces, so this is a text
        line = " ".join(words)
    else:
        line = " ".join(map(shlex.quote, (words + [v for part in parts[1:] for v in flow.values(*part, nth)])[bool(twice):]))
    line = TOOL.sub(r"\1\2", line)
    if HOLE in (string_at(flow.text, parts[0][0])[0] or ""):          # f"{tool} x" shows what is missing, and the shell's rules see to it
        return line
    return UNKNOWN.sub(r"\1:", WRAPS.sub(r"\1command", SCRIPT.sub(":", line)))


def blank(m):
    return " " * len(m.group(0))
