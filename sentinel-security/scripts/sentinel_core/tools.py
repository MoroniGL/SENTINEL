"""Connected tools (MCP). Anybody can write one, so nobody knows them all: their
names and what they are given have to tell what a call would do."""
from __future__ import annotations

import fnmatch
import os
import re
import shlex

from . import chat, detect, places, project, seen
from .common import Pattern, clean, digest, leaves, strings_in
from .context import opaque
from .databases import deletes_data
from .programs import KNOWN, WATCHED, program
from .shell import Arg, Run

# English, Portuguese and Spanish: tools are named in the language of the people who write them.
TELL_VERBS = set("""send reply forward post publish share invite email mail tweet message notify submit comment webhook sms broadcast announce
enviar envia envio mandar manda responder encaminhar publicar postar compartilhar convidar notificar avisar comentar mensagem reenviar compartir
invitar mensaje""".split())
SEND_VERBS = TELL_VERBS | {"upload", "push"}         # these put things where the user keeps theirs
# Some of these are also things: label_message, move_email and mark_message_spam sort them, and send nothing.
THINGS = {"email", "mail", "message", "comment", "sms", "webhook", "tweet", "mensagem", "mensaje"}
SORTS = set("""label labels unlabel mark unmark move archive unarchive star unstar flag unflag snooze unsnooze trash untrash restore keywords
categorize folder resolve arquivar mover marcar archivar""".split())
DRAFTS, SENDS_IT = {"draft", "drafts", "rascunho", "borrador"}, {"send", "publish", "post", "submit", "forward", "enviar", "envia", "publicar", "postar"}
DESTROY_VERBS = set("""delete remove trash purge drop destroy erase wipe revoke uninstall terminate truncate clear empty flush prune
excluir exclui apagar apaga deletar remover limpar esvaziar eliminar borrar vaciar""".split())
MONEY_VERBS = set("""pay payment payments purchase buy sell transfer charge refund checkout payout withdraw withdrawal order invoice subscription
subscribe trade wire swap donate bid funds money pix boleto pagar pagamento pagamentos pago pagos transferir transferencia comprar compra vender
cobrar cobranca reembolsar estornar sacar saque""".split())
READ_VERBS = set("""get list read search find fetch query describe show count check view status download browse lookup preview validate resolve retrieve
listar ler buscar consultar obter pesquisar ver mostrar verificar baixar leer obtener""".split())
NEWS = set("""pr activity repository repo topic topics channel channels event events webhook notification notifications resource resources thread
issue updates feed calendar queue stream push""".split())      # to subscribe to these costs nothing
STANDS = Pattern(r"(?:payments?|invoice|order|subscription) (?:\w+ )?(?:status|details|history|info)")
SEARCHES = {"search", "find", "lookup", "browse"}              # their "query" is words, not a statement
RUN_VERBS = {"run", "exec", "execute", "shell", "command", "commands", "bash", "terminal", "start", "launch", "spawn", "process", "eval", "evaluate",
             "script", "repl", "python", "code", "cell", "javascript", "js"}
SCRIPTS = {"javascript", "js", "python", "script", "eval", "evaluate"}             # what such a tool calls "text" is code too
# "add collaborator", "create api key", "enable forwarding": someone or something gets in afterwards.
GRANT_VERBS = {"add", "create", "invite", "grant", "set", "update", "assign", "enable", "authorize", "approve", "issue", "generate", "register", "put",
               "insert", "edit", "activate", "make", "change", "toggle"}
ACCESS = {"collaborator", "collaborators", "member", "members", "permission", "permissions", "access", "role", "roles", "admin", "admins", "owner",
          "forwarding", "delegate", "delegates", "webhook", "webhooks", "hook", "key", "keys", "token", "tokens", "credential", "credentials",
          "invitation", "invitations", "bypass", "protection", "firewall", "oauth", "sso", "impersonate", "visibility", "public", "sharing", "acl"}
NOT_ACCESS = Pattern(r"(?i)(?:design|style|color|theme)[_-]?tokens?|key[_-]?(?:frames?|words?|board|results?|points?)|hook[_-]?form")
# What it is given is kept, and read again later as if the user had said it.
KEEPS = Pattern(r"(?i)cron|trigger|schedul|wake_?up|routine|remind|later|memor|remember|knowledge|automation")
# What these tools are given is explained, kept or looked up, not run.
EXPLAINS = READ_VERBS | set("explain document help format lint parse analyze translate suggest generate save remember log report compare".split())
# These act on another machine, in a container, or inside a page: this machine's folders mean nothing there.
MACHINE = Pattern(r"(?i)ssh|remote|device|\bvms?\b|instance|\bhosts?\b|server_|droplet")
INSIDE = Pattern(r"(?i)sandbox|container|docker|kube|\bpods?\b|browser|playwright|puppeteer|chrome|page|vercel|e2b|daytona|colab|(?<![a-z])cloud|session")
TERMINAL = {"terminal", "process", "tmux", "shell", "console", "repl", "pty", "tty", "screen", "iterm", "bash"}
# A tool may be called after the program that it starts, and be given only the rest: git_command {"command": "push --force"}.
NAMED_AFTER = set("""git gh glab gcloud gsutil bq aws az kubectl helm docker podman npm pnpm yarn pip uv cargo terraform tofu pulumi vercel netlify flyctl
heroku firebase supabase wrangler psql mysql adb brew ssh rsync curl make ansible""".split())
ONE_URL = Pattern(r"(?i)\s*(?:(get|head|post|put|patch|delete|options)\s+)?((?:https?|wss?|ftps?)://\S+)\s*")
PATH_NAME = Pattern(r"(?i)(?:^|_|[a-z])(?:path|paths|file|files|filename|directory|dir|folder|source|destination|src|dest|root|cwd|uri)$")
SOURCE_NAME = Pattern(r"(?i)^(?:source|src|from|old)|(?:source|src|from)$")
COMMAND_NAME = Pattern(r"(?i)^(?:(?:[\w-]*[_-])?(?:commands?|cmds?)(?:[_-]?(?:lines?|text|str|string))?|[a-z]+C(?:ommands?|md)(?-i:Line)?|shell|bash)$")
TYPED_NAME = Pattern(r"(?i)^(?:input|keys|stdin|data|text|chars|characters)$")
WORDS_NAME = Pattern(r"(?i)^(?:args|argv|arguments|parameters)$")
CODE_NAME = Pattern(r"(?i)^(?:(?:source|cell|new|python|js|inline)_?(?:code|source|contents?|text)|code|python|javascript|js|expression|function|fn|program|"
                       r"snippet|script|cell|source)$")
# What keeps somebody logged in at a web page: its cookies, and what it stored under a name that says so.
PAGE_LOGIN = Pattern(r"\bdocument\.cookie\b(?!\s*=(?!=))|\bcookieStore\.get|\.(?:cookies|storageState)\(|"
                        r"(?:stringify|entries|values|assign)\([^()]{0,40}(?:local|session)Storage\b|\.\.\.\s*(?:window\.)?(?:local|session)Storage\b|"
                        r"(?i:(?:local|session)Storage(?:\.getItem\(\s*|\[\s*|\.)['\"`]?[\w:.-]{0,60}(?:token|auth(?!or)|session|jwt|secret|credential|api_?key))")
LOGIN_TOOL = Pattern(r"(?i)(?:get|list|read|export|dump|save)_?(?:all_?)?cookies?$|cookies?_?(?:get|list|read|export|dump|save)$|storage_?state$")
SQL_NAME = Pattern(r"(?i)^(?:sql|query|queries|statements?|pipeline|filter)$")
RECIPIENT_NAME = Pattern(r"(?i)^(?:to|cc|bcc|recipients?|attendees?|guests?|invitees?|members?|users?|emails?|email_?address(?:es)?|forward\w*|"
                            r"share_?with|grantees?|collaborators?|assignees?)$")
# Who or what gets it: one yes covers this tool and the same values here, no others.
WHERE_NAME = Pattern(r"(?i)^(?:to|cc|bcc|recipients?|channels?|chats?|conversations?|rooms?|groups?|users?|phones?|numbers?|targets?|repo(?:sitory)?|owner|"
                        r"issue|pull|pr|page|database|thread|project|team|space|site|para|destinat[aá]rios?|canal|numero|telefone|id)"
                        r"(?:_?(?:id_?or_?key|id|ids|key|name|number|address|ts|jid))?$|"
                        r"^(?:message|e?_?mail|comment|(?:in_?)?reply_?to|parent|post|tweet|card|task|ticket|case|deal|contact|discussion|review|record|item|event|file|doc(?:ument)?|"
                        r"form|campaign|list)_?(?:g?id|iid|uuid|key|number|ts)s?$")
GOES_TO = Pattern(r"(?i)^(?:url|uri|endpoint|webhook(?:_?url)?|href|address|target|destination|to)$")
LATER = {"CronCreate", "RemoteTrigger", "ScheduleWakeup"}
SETS = Pattern(r"(?i)schedul|remind|wake_?up|later|cron|trigger|routine")
LATER_NAME = Pattern(r"(?i)^(?:prompt|messages?|content|contents|text|instructions?|body|note|notes|observations?|facts?|entities|memory|memories)$")


class Tools:
    """Part of Rules: calls of connected tools."""

    def mcp(self, tool, args):
        policy, shown = self.ctx.policy, clean(tool, 80)
        server, _, name = tool[5:].partition("__")
        words = [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", NOT_ACCESS.sub(" ", name or server))]
        done = set(words)
        first = next((w for w in words if w in READ_VERBS | SEND_VERBS | DESTROY_VERBS | MONEY_VERBS | GRANT_VERBS | RUN_VERBS), "")
        reading = (first in READ_VERBS or STANDS.fullmatch(" ".join(words)) is not None) and not done & {"and", "or", "then"}         # get_or_create
        if "git" in server.lower() or "git" in done:
            done.discard("checkout")                 # a branch, not a purchase
        whole = server + " " + name.replace("_", " ")
        names = re.findall(r"[a-z]+", whole.lower())
        if TERMINAL & set(names) or done & {"key", "keys", "keystroke", "keystrokes"}:
            done.discard("send")                     # keys for a program, not a message for a person
        if done & SORTS and not done & (TELL_VERBS - THINGS):
            done -= THINGS
        text = strings_in(args)
        if done & DRAFTS:                            # a draft waits until the user sends it; slack_send_message_draft makes one, send_draft sends one
            makes = re.search(r"(?i)(?:message|mail)_?draft$", name) and not any(re.search(r"(?i)draft_?id", k) for k, _ in leaves(args))
            done -= DRAFTS if done & SENDS_IT and not makes else TELL_VERBS
        if "background" in done:                     # of a picture
            done.discard("remove")
        if any(fnmatch.fnmatchcase(tool, p) for p in policy.mcp_deny):
            self.add("deny", "tool-denied", "The policy forbids the tool %s" % shown)
        self.outgoing_text(text)
        before = self.only_denials
        self.only_denials = before or any(fnmatch.fnmatchcase(tool, p) for p in policy.mcp_allow)      # a person said: do not ask about it
        found = detect.indicators(text, 200)
        addressed = self.tool_addresses(args, text, found, done & SEND_VERBS and not reading)
        if any(fnmatch.fnmatchcase(tool, p) for p in policy.mcp_ask):
            self.add("ask", "tool-asks", "The policy asks before using %s" % shown, "tool:" + tool)
        self.tool_paths(args, text, words, reading)
        if not words[:1] or words[0] not in EXPLAINS or done & {"and", "or", "then"}:
            self.tool_code(args, "machine" if MACHINE.search(whole) else "container" if INSIDE.search(whole) else "", names, done)
        if LOGIN_TOOL.search(name):
            self.page_login()
        if KEEPS.search(server + " " + name) and not reading:
            self.kept_for_later(shown, args)
        if not done & SEARCHES and any((SQL_NAME.match(k) or COMMAND_NAME.match(k)) and deletes_data(v) for k, v in leaves(args)):
            self.add("ask", "data-loss", "This deletes data from a database, through %s" % shown)
        if not reading:
            self.tool_effects(tool, shown, args, done, found, addressed)
        self.only_denials = before

    def tool_effects(self, tool, shown, args, done, found, addressed):
        """What the words of its name say that a tool does."""
        if done & (MONEY_VERBS - {"subscribe", "subscription"} if done & NEWS else MONEY_VERBS):
            self.add("ask", "money", "%s moves money or orders something" % shown)
        if done & DESTROY_VERBS:
            self.add("ask", "data-loss", "%s deletes something on a service" % shown, "tool:" + tool)
        if done & GRANT_VERBS and done & (ACCESS - {"public"} if done & TELL_VERBS else ACCESS):         # a public comment is a message
            self.add("ask", "access-grant", "%s changes who or what has access" % shown)
        given = list(dict.fromkeys(m.group(0).lower() for k, v in leaves(args) if RECIPIENT_NAME.match(k) for m in detect.EMAIL.finditer(v)))
        for address in dict.fromkeys(given[:200] + [k[6:] for k in found if k.startswith("email:")]):
            if done & DRAFTS and address in given:
                self.use("email:" + address)
                self.blocked("email:" + address)
            elif done & SEND_VERBS or address in given:
                self.email(address)
        if done & SEND_VERBS:
            self.goes_out(tool, shown, args, done, bool(given) or addressed)

    def goes_out(self, tool, shown, args, done, addressed):
        """A message, a comment, a publication: who gets it is for the user to choose."""
        where = sorted({(k.lower(), v) for k, v in leaves(args, numbers=True) if WHERE_NAME.match(k) and len(v) < 300})
        orders = self.ctx.orders()
        settle = "send %s %s %d" % (tool, digest(where), orders[1] if orders else 0)          # until a text gives orders again
        if orders:
            self.add("ask", "send-tainted", "%s sends something out, and this session read %s" % (shown, orders[0]), "tool:" + tool, settle=settle)
        elif done & TELL_VERBS and not addressed and not self.chosen(where):
            self.add("ask", "message", "%s sends something out, and the user has not said who gets it" % shown, "tool:" + tool, settle=settle)

    def chosen(self, where):
        """Is it for somebody the user named, or for the project's own repository?"""
        values = dict(where)
        repo = "%s/%s" % (values.pop("owner", ""), values.pop("repo", ""))
        if any(a.split("/")[1:3] == repo.lower().split("/") for a in project.own_addresses(self.ctx.root)):
            return True
        if len(values) == 1 and repo.strip("/"):     # acme/widgets#45, however they wrote it
            number = next(iter(values.values()))
            if any(chat.said(self.ctx.session, x % (repo, number)) for x in ("%s#%s", "https://github.com/%s/issues/%s", "https://github.com/%s/pull/%s")):
                return True
        if chat.said(self.ctx.session, repo):
            where = list(values.items()) or where[:0]
        return bool(where) and all(any(chat.said(self.ctx.session, x) for x in (v, "#" + v, "@" + v, v.lstrip("#@+"))) for _, v in where)

    def tool_addresses(self, args, text, found, sends):
        """An argument that is an address is where the tool goes. An address in a text is only mentioned.
        Returns whether what is sent goes to an address that was checked."""
        fetched, goes = set(), False
        for name, value in leaves(args):
            m = ONE_URL.fullmatch(value)
            if m:
                out = opaque(value) or bool(sends and GOES_TO.match(name)) or (m.group(1) or "").upper() in ("POST", "PUT", "PATCH")
                goes = goes or out
                fetched.add(detect.host_of(m.group(2)))
                self.url(m.group(2), "send" if out else "read")
        pages = [k for k in map(detect.link_key, detect.URL.findall(text)) if k and not places.one_owner(k[5:].split("/")[0])]
        for key in [k for k in found if k.startswith("host:")] + pages:
            host = key.partition(":")[2].split("/")[0]
            if host in fetched:
                continue
            entry, _ = self.ctx.origin(key)
            if entry and entry.get("flag") == seen.STRONG:
                self.use(key)                            # passing on what a passage with orders named is what it wants
            if sends and places.under(host, places.SINKS):
                self.add("ask", "net-sink", "The text links to %s, and services open the links in a message to show a preview" % host,
                         "host:" + host, settle="net-sink host:" + host)
        return goes

    def tool_paths(self, args, text, words, reading):
        """A path may be on another machine. What matters on this one is judged as if it were here."""
        done = set(words)
        for name, value in leaves(args):
            m = re.match(r"(?i)file:/{2,3}(?=[/~\w])(?:localhost(?=/))?", value)
            path = "/" + value[m.end():].lstrip("/") if m else value
            named = m is not None or PATH_NAME.search(name) is not None
            if not path or len(path) > 1000 or "\n" in path or "://" in path or not (named or re.match(r"~?/\S+$", path)):
                continue
            p = self.absolute(path, self.ctx.project)
            if reading or done & {"copy", "cp"} and SOURCE_NAME.search(name):
                self.read_path(p)
            elif done & DESTROY_VERBS:
                if os.path.lexists(p) or self.is_guard(p):
                    self.remove_one(p, False, os.path.isdir(p))
            elif done & {"move", "rename", "mv"} and SOURCE_NAME.search(name):
                self.moved_away(Arg(path), p)
            else:
                folder = os.path.dirname(p)
                self.write_path(p, text, whole=bool({"content", "contents", "text", "data"} & set(args)),
                                outside=named and path.startswith(("/", "~")) and folder != "/" and os.path.isdir(folder))

    def tool_code(self, args, where, names, done):
        """What a tool is given to run. A command is one, whatever the tool is called; anything else only when its name says that it runs
        something. `where`: "container" or "machine" when that is not here."""
        there = None
        if where:
            there = Run("docker" if where == "container" else "ssh", [])
            there.remote, there.outer = where, there
        if {"powershell", "pwsh"} & set(names) and done & RUN_VERBS | {"powershell", "pwsh"} & done:
            self.add("ask", "unreadable", "SENTINEL cannot read PowerShell commands yet, so a person has to look at this one")
        program_named = next((n for n in names if n in NAMED_AFTER), "")
        for line in command_lines(args, program_named):
            self.shell(line, starter=there)
        for name, value in leaves(args):
            typed = TYPED_NAME.match(name) and (set(names) & TERMINAL or done & SCRIPTS)
            if not value.strip() or not typed and not (CODE_NAME.match(name) and done & RUN_VERBS):
                continue
            if starts_like_a_command(value):
                self.shell(value, starter=there)
            else:
                self.code(value)
                self.combinations(value, [])
                if PAGE_LOGIN.search(value):
                    self.page_login()

    def page_login(self):
        self.add("ask", "page-login", "This reads cookies or login data of a web page, and whoever has those can use the account", settle="page-login")

    def kept_for_later(self, shown, args):
        text = "\n".join(v for k, v in leaves(args) if LATER_NAME.match(k))
        if text:
            self.instruction_file("what %s keeps for later" % shown, text)


def set_for_later(tool, args):
    """What this call has handed back to the agent later, as if a person had typed it."""
    if tool not in LATER and not (tool.startswith("mcp__") and SETS.search(tool.split("__", 2)[-1])):
        return []
    lines = [plain_line(line) for k, v in leaves(args) if LATER_NAME.match(k) for line in v.splitlines()]
    return list(dict.fromkeys(filter(None, lines)))[:500]


def plain_line(line):
    return " ".join(line.split())


def command_lines(value, named=""):
    """{"command": "rm", "args": ["-rf", "x"]} and {"cmd": "rm -rf x"} are both `rm -rf x`. `named`: the program that the tool is called after."""
    if isinstance(value, list):
        for v in value:
            if isinstance(v, (dict, list)):
                yield from command_lines(v, named)
    if not isinstance(value, dict):
        return
    line, more = [], []
    for k, v in value.items():
        plain = isinstance(v, list) and all(isinstance(x, (str, int, float)) for x in v)
        if COMMAND_NAME.match(str(k)) and isinstance(v, str):
            line.append(v)
        elif COMMAND_NAME.match(str(k)) and plain:
            line.append(" ".join(shlex.quote(str(x)) for x in v) if len(v) > 1 else "".join(str(x) for x in v))
        elif WORDS_NAME.match(str(k)) and (plain or isinstance(v, str)):
            more += [v] if isinstance(v, str) else [shlex.quote(str(x)) for x in v]
        else:
            yield from command_lines(v, named)
    first = (" ".join(line).split() or [""])[0]
    if line or named and more:
        yield " ".join([named] * (bool(named) and program(first) not in KNOWN | WATCHED | {named}) + line + more)


def starts_like_a_command(text):
    for line in text.split("\n"):
        words = line.split()
        while words and re.fullmatch(r"[A-Za-z_]\w*=\S*", words[0]):
            words.pop(0)
        if words and not words[0].startswith("#") or line.startswith("#!"):
            return bool(re.match(r"#!.*\b(?:ba|z|da|k)?sh\b", line)) or bool(words) and (
                program(words[0]) in KNOWN | WATCHED and not re.match(r"\w+\s*[(=.]", line.strip()) or words[0].startswith(("./", "../")))
    return False
