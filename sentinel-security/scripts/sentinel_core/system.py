"""The machine itself: administrator rights, disks, protections, services, other
agents, databases, and programs that print credentials."""
from __future__ import annotations

import glob
import os
import re

from . import databases, places
from .common import Pattern, clean, is_within, read_text
from .context import nice_path
from .databases import DATABASES, deletes_data
from .programs import BETWEEN, LIBRARY_FROM_ENV, OPTIONS_FROM_ENV, PRINTERS, PRIVILEGE, RUN_FROM_ENV, SCRIPT_FROM_ENV
from .shell import ASSIGN, DECLARE, HOLE, NOWHERE, Arg, one_word, option_value, option_values, positional, told, whole_options

# Users, kernel and mounts: these are an administrator's, also when the agent already runs as root.
ADMIN = {"usermod", "useradd", "adduser", "userdel", "groupadd", "groupmod", "gpasswd", "chpasswd", "visudo", "vipw", "setcap", "insmod",
         "modprobe", "rmmod", "nsenter", "dseditgroup", "sysadminctl"}
# These rewrite a disk, unless all of their options, and the commands of parted, are among those that only show something.
DISKS = {name: Pattern(rx) for name, rx in {
    "wipefs": r"-[OnpiqJ]+|--(?:no-act|parsable|noheadings|json|output)(?:=.*)?", "fdisk": r"-[lxsuobLt]+|--(?:list|getsz|output|units|color|type)\S*",
    "sfdisk": r"-[ldJsgFTVoqu]+|--(?:list|dump|json|show|verify|output|quiet)\S*", "gdisk": r"-l", "sgdisk": r"-[pvLiEDfF]+|--(?:print|verify|list-types|info)\S*",
    "parted": r"-[lsmaj]+|--(?:list|script|machine|json|align)\S*|print|unit|s|[kmgt]i?b|cyl|chs|align-check|free|devices|all|list|quit|help",
    "cfdisk": r"(?!)",
    "mkswap": r"(?!)", "blkdiscard": r"(?!)", "sg_format": r"(?!)", "sg_sanitize": r"(?!)"}.items()}
AGENTS = {"codex", "gemini", "aider", "cursor-agent", "opencode", "goose", "qwen", "crush", "copilot", "amp"}
# Options of Claude Code that take a value.
CLAUDE_VALUES = ("add-dir", "agent", "agents", "append-system-prompt", "debug-file", "effort", "fallback-model", "input-format", "max-budget-usd",
                 "mcp-config", "model", "name", "output-format", "permission-mode", "plugin-dir", "scope", "session-id", "setting-sources",
                 "settings", "system-prompt")


def line_with(pattern):
    """A pattern for the beginning of a command line. ~ stands for a space, and perhaps some options."""
    return Pattern("(?x:%s)" % pattern.replace("~", BETWEEN))


PRINTS_SECRETS = line_with(r"""
    security~(?:find-(?:generic|internet)-password\b.*\s-[a-z]*[wg]|dump-keychain|export)
  | secret-tool~(?:lookup|search)
  | pass~(?!(?:ls|list|find|search|git|insert|generate|init|mv|cp|rm|edit|help|version)\b)[^-\s]
  | op~(?:read|item~get|document~get|inject) | bw~(?:get|export) | lpass~(?:show|export)
  | vault~(?:kv~get|read|print~token) | gpg2?\s.*--export-secret
  | aws~(?:configure~(?:get~\S*(?:secret|key|token)|export-credentials)|sts~(?:get-session-token|assume-role\S*|get-federation-token)
      |secretsmanager~(?:batch-)?get-secret-value|ssm~get-parameter\S*\s.*--with-decryption|iam~create-access-key)
  | gcloud~(?:auth~(?:application-default~)?print-\S+|secrets~versions~access|iam~service-accounts~keys~create)
  | az~(?:account~get-access-token|keyvault~secret~show)
  | (?:kubectl|oc)(?=.*\s(?:-o|--output)(?!\s*=?\s*(?:name|wide)\b))\s(?:.*\s)?get~(?:[\w.]+,)*secrets?\b
  | (?:kubectl|oc)\s(?:.*\s)?(?:config~view\b.*--raw|create~token(?!\S))
  | heroku~config(?::get)?(?:\s+(?!set\b)|$) | netlify~env:(?:get|list) | railway~variables | doppler~secrets | infisical~(?:secrets|export)
  | fly(?:ctl)?~auth~token | gh~auth~(?:token|status\b.*\s(?:-[a-z]*t|--show-token)\b) | git~credential(?:-\S+)?~(?:fill|get)
  | npm~token~(?:list|create) | (?:docker|podman|nerdctl)~(?:container~)?inspect\b.*\.Config\.Env | sops\s(?:.*\s)?(?:-d|--decrypt|decrypt)\b
  | ansible-vault~(?:view|decrypt) | chamber~(?:read|export) | (?:terraform|tofu)~state~pull | pulumi\s+\S.*--show-secrets
  | stripe~config\b.*\s--list | dotenv(?:\s+-[ef]\s+\S+)*\s+list(?!\S) | dotenvx~(?:get(?=\s*(?:-|\Z))|keypair)
""")
# What gives a person or a program access, opens something to everybody, or makes a key for that.
GRANTS = line_with(r"""
    aws\s(?:.*\s)?(?:(?:attach|put)-(?:user|role|group)-policy|update-assume-role-policy|create-(?:policy-version|user|login-profile|access-key|grant)
      |add-user-to-group|put-(?:bucket-(?:acl|policy|website)|object-acl|key-policy|resource-policy)|(?:put|delete)-public-access-block|add-permission
      |set-repository-policy|modify-(?:image|snapshot|db-snapshot|db-cluster-snapshot)-attribute|authorize-security-group-ingress|create-function-url-config)\b
  | aws\s.*\s--(?:acl[ =](?:public|authenticated)-|grants?\b)
  | gcloud\s.*(?:\b(?:add-iam-policy-binding|set-iam-policy|add-invoker-policy-binding)\b|\s--allow-unauthenticated\b)
  | gcloud\s.*\bfirewall-rules~(?:create|update)\b | gsutil\s.*\b(?:iam|acl|defacl)~(?:ch|set)\b
  | az~(?:role~assignment~create|ad~(?:sp|app|group~member)~(?:create|add|credential)|keyvault~set-policy)\b | az\s.*\s--public-access\b
  | (?:kubectl|oc)\s(?:.*\s)?(?:create~(?:cluster)?rolebinding|adm~policy~add-\S+)\b
  | (?:npm|pnpm|yarn~npm)~(?:owner~add|team~add|access~(?:public|grant|set~status=public))\b
  | (?:gem|cargo)~owner\b.*\s(?:-\w*a|--add)
  | heroku~access:add\b | (?:vercel|netlify|fly(?:ctl)?)~(?:teams?|orgs?|members?)(?::|~)(?:invite|add)\b
""")
# Where packages come from, and what keeps running or comes back after the task.
SOURCES = line_with(r"""
    (?:npm|pnpm|yarn)~(?:c(?:onfig)?~)?set~(?:\S*registry|npmRegistryServer) | pip3?~config~set~\S*(?:index-url|find-links|proxy)
  | gem~sources?\b.*\s(?:-\w*a|--add) | bundle~config~(?:set~)?\S*mirror | poetry~source~add
  | go~env\b.*\sGO(?:PROXY|NOSUM\w+|SUMDB|PRIVATE|INSECURE|FLAGS)=
""")
# npm does not check any more that a server is who it says it is.
UNCHECKED = line_with(r"""
    (?:npm|pnpm|yarn)~(?:c(?:onfig)?~)?set~(?:strict-ssl|enableStrictSsl)(?:=|~)(?:false|0|null)\b | pip3?~config~set~\S*trusted-host
  | composer~config\b.*\s(?:secure-http~false|disable-tls~true)\b | (?:conda|mamba)~config\b.*\sssl_verify~(?:false|no|0)\b
""")
LASTS = line_with(r"""
    (?:systemctl|launchctl|loginctl|rc-update)~(?:(?:re)?enable|enable-linger|link|load|bootstrap|submit|add(?:-wants|-requires)?)\b
  | update-rc\.d~\S+~(?:defaults|enable)\b | chkconfig\s(?:.*\s)?(?:--add|on)\b | schtasks\s(?:.*\s)?[/-](?i:create)\b
  | brew~services~(?:start|restart|run)\b | pm2~(?:startup|save)\b | systemd-run\s.*(?:--on-|--timer)
""")
SECRET_VARIABLE = Pattern(r"(?i)\w{0,80}(?:SECRET|TOKEN|PASSW(?:OR)?D|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?)\w{0,80}")
# …but not the address, the place or the name of a secret, nor how many words a model may write.
NO_SECRET = Pattern(r"(?i)\w{1,80}_(?:URL|URI|NAME|PATH|FILE|DIR|ID|TTL|TYPE|LIMIT|COUNT|ENDPOINT|REGION|ARN|EXPIRY|EXPIRES\w{0,9}|LENGTH|VERSION)"
                    r"|(?:\w{1,60}_)?(?:MAX|MIN|NUM|TOTAL|INPUT|OUTPUT|PROMPT|COMPLETION|CONTEXT)_(?:\w{1,30}_)?TOKENS?(?:_\w{1,30})?"
                    r"|GOOGLE_APPLICATION_CREDENTIALS")
# A line of a .env file, and a value in one that everybody may see.
NAMED_VALUE = Pattern(r"\s*(?:#.*|(?:export\s+)?[A-Za-z_][\w.-]{0,80}\s*=.*)?")
PLAIN_VALUE = Pattern(r"""(?i)\s*(["']?)(?:\d{1,5}|true|false|yes|no|on|off|null|none|dev(?:elopment)?|prod(?:uction)?|stag(?:e|ing)|test(?:ing)?|local|debug|info
    |warn(?:ing)?|error|(?:https?://)?(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::\d{1,5})?/?)?\1\s*(?:\#.*)?""", re.X)
ENV_FILE = Pattern(r"(?i)\.env(?:\..+)?|.*\.env|\.envrc")
SHOWN = Pattern(r"\$\{?([A-Za-z_]\w{0,80}|%s)" % HOLE)                # the hole: ${!x}, a variable whose name is in another one
OF_THE_SHELL = set("""PIPESTATUS pipestatus RANDOM SRANDOM SECONDS LINENO BASHPID PPID UID EUID EPOCHSECONDS EPOCHREALTIME SHLVL FUNCNAME OSTYPE
HOSTTYPE MACHTYPE BASH_VERSION ZSH_VERSION OPTIND PWD OLDPWD""".split())
# Programs that say their own words again, like echo. $((API_TOKEN)) is no number, so the shell shows it in what it complains about.
SAYS_AGAIN = {"basename", "dirname", "realpath", "readlink", "expr", "date", "seq", "yes", "figlet", "toilet", "banner", "cowsay", "cowthink"}
COUNTED = Pattern(r"\$\(\([^()\n]{0,200}?\b(\w{0,60}(?:TOKEN|SECRET|PASSWORD|PASSWD|_KEY))\b")
OF_JQ = Pattern(r"(?<![\w.$])(?:\$ENV|env)\.([A-Za-z_]\w{0,80})(?!\s*(?:\||[=!]=))")
# echo "${X:-none}" prints X when there is one.
OR_ELSE = Pattern(r"\b(?:echo|printf)\s[^;&|\n]{0,300}?\$\{([A-Za-z_]\w{0,80}):?[-=]")
GIT_STARTS = Pattern(r"(?i)(?:core\.(?:sshcommand|hookspath|pager|editor|fsmonitor|gitproxy)|sequence\.editor|credential|protocol|url\."
                        r"|http\..*(?:proxy|sslverify)|http\.(?:proxy|sslverify)|alias\.|remote\..*(?:url|uploadpack|receivepack|proxy)|filter\."
                        r"|diff\..*(?:command|textconv)|diff\.external|merge\..*driver|gpg\..*program|include(?:if)?\.|pager\.|browser\.|init\.templatedir"
                        r"|(?:diff|merge|gui)tool\..*cmd|interactive\.difffilter|(?:tar|trailer)\..*(?:command|cmd)|uploadpack\.packobjectshook|man\..*cmd"
                        r"|sendemail\..*(?:cmd|smtpserver)|core\.(?:askpass|alternaterefscommand))")
REGISTRIES = {"npm_config_registry", "pip_index_url", "pip_extra_index_url", "uv_index_url", "uv_default_index", "uv_index", "goproxy",
              "yarn_registry", "yarn_npm_registry_server", "bundle_mirror__https://rubygems__org/", "pip_find_links"}
# What `claude mcp …` and `claude plugin …` do that lasts, besides adding.
CLAUDE_COMMANDS = set("accept-program agents attach auth auto-mode config doctor gateway import install logs mcp plugin plugins project purge "
                      "remote-control respawn rm setup-token stop kill ultrareview update upgrade".split())
CLAUDE_CHANGES = set("i install uninstall set remove rm update enable disable init new configure prune autoremove restore-set-aside".split())


def only_shows(prog, words):
    """Does this look at the disk and leave it alone? `sgdisk -p` prints the table, `sgdisk -Z -p` wipes it first, and `blkdiscard -l 1G` is a length."""
    given = [w for w in words if w.startswith("-") or prog == "parted" and re.match(r"[a-z]", w)]
    return bool(given or prog == "wipefs") and all(DISKS[prog].fullmatch(w) for w in given)


def only_names(path, pattern=False):
    """Is every line of this .env file NAME=…, so that what stands before the = shows no value? Of a pattern, all files that it means."""
    files = sorted(glob.glob(path))[:20] if pattern else [path]
    texts = [read_text(f) for f in files if ENV_FILE.fullmatch(os.path.basename(f))]
    return len(texts) == len(files) > 0 and all(t and all(map(NAMED_VALUE.fullmatch, t.splitlines())) for t in texts)


def secret_name(name):
    """Does a variable of this name hold a secret?"""
    return bool(SECRET_VARIABLE.fullmatch(name) and not NO_SECRET.fullmatch(name))


def may_hold(path, name):
    """Could this variable have a value from this .env file that nobody should see? One that cannot be read, or that does more than give
    values, could have set anything."""
    if not only_names(path):
        return True
    given = re.compile(r"\s*(?:export\s+)?%s\s*=(.*)" % (r"[\w.-]+" if name == HOLE else re.escape(name)))
    return any(m and not PLAIN_VALUE.fullmatch(m.group(1)) for m in map(given.fullmatch, read_text(path).splitlines()))


def on_screen(run, reader):
    """Does a person, or the agent, see what this prints? `echo "$X" | docker login --password-stdin` and `x=$(printenv X)` hand it on."""
    if not reader.passes_on(run):
        return not run.writes and not run.sub
    readers = [r for r in reader.runs if any(run is x for x in r.feeds())]
    return not any(r.writes for r in [run] + readers) and all(r.name in PRINTERS for r in readers)


class System:
    """Part of Rules: what a program does to the machine around the project."""

    # -- the environment a program gets ----------------------------------------
    def environment(self, run, depth):
        """Variables that make a program start something, load code, or stop checking servers."""
        given = dict(run.env)
        if run.prog in DECLARE:
            for a in run.args:
                m = ASSIGN.match(a.text)
                if m:
                    given[m.group(1)] = Arg([t[m.end():] for t in a.texts], a.dynamic)
        for name, value in given.items():
            mark = (name, tuple(value.texts))
            if mark in self.judged_env:
                continue
            self.judged_env.add(mark)
            self.variable(name, value, depth)

    def variable(self, name, value, depth):
        text, low = value.text, name.lower()
        if name in RUN_FROM_ENV or name in SCRIPT_FROM_ENV:
            if value.dynamic:
                self.ask_command("unreadable", "%s makes programs run something that is only known when it runs" % name)
            for t in value.texts:
                t = t.strip().lstrip("|").lstrip("-").strip()
                if t and not value.dynamic:
                    self.shell("%s %s" % ({"python": "python3"}.get(SCRIPT_FROM_ENV[name], "sh"), t) if name in SCRIPT_FROM_ENV else t, depth + 1)
        elif name in OPTIONS_FROM_ENV and re.search(r"[\s/!=]", text):
            for t in value.texts:
                form = OPTIONS_FROM_ENV[name]
                self.shell(form % (t.replace("'", "'\\''") if "'" in form else t), depth + 1)
        elif name in LIBRARY_FROM_ENV and text:
            self.ask_command("unreadable", "%s makes programs load code that SENTINEL cannot read (%s)" % (name, clean(text, 60)))
        elif name in ("NODE_OPTIONS", "RUBYOPT", "PERL5OPT", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"):
            for m in re.finditer(r"(?:^|\s)(?:--(?:require|import|loader|experimental-loader)[ =]|-r\s*)(\S+)", text):
                if m.group(1).startswith("data:"):
                    self.add("deny", "remote-exec", "%s carries code that would run hidden" % name)
                elif re.match(r"\.{0,2}/", m.group(1)):
                    self.shell("%s %s" % ("ruby" if name == "RUBYOPT" else "node", m.group(1)), depth + 1)
            if re.search(r"-(?:javaagent|agentpath|agentlib):", text) or name == "PERL5OPT" and re.search(r"-[Md]", text):
                self.ask_command("unreadable", "%s makes programs load code that SENTINEL cannot read (%s)" % (name, clean(text, 60)))
        elif re.fullmatch(r"GIT_CONFIG_(?:KEY_\d+|PARAMETERS)", name) and GIT_STARTS.search(text) \
                or name in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM") and text not in ("", "/dev/null"):
            self.ask_command("control-off", "This changes how git connects, or which program it starts (%s)" % clean(text, 60))
        elif name in ("NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY") and text == "0" or name == "GIT_SSL_NO_VERIFY" and text not in ("", "0", "false") \
                or low == "npm_config_strict_ssl" and text == "false" or name in ("CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE") and not text:
            self.ask_command("control-off", "This turns off the check that servers are who they say they are (%s)" % name)
        elif low in ("http_proxy", "https_proxy", "all_proxy") and text:
            self.to_urls([value], "send")
        elif low in REGISTRIES and text:
            for t in re.split(r"[,|\s]+", text):
                if "://" in t:
                    self.to_urls([Arg(t, value.dynamic)], "exec")

    # -- power -------------------------------------------------------------------
    def power(self, run, prog):
        level = self.ctx.policy.commands_privilege_escalation
        words = run.words()
        if prog in PRIVILEGE or prog == "systemd-run" and "--user" not in words:
            self.add(level, "privilege", "%s runs this with administrator rights" % prog, fix="Ask the user to run that step.")
        elif prog in ADMIN or prog == "passwd" and words[:1] != ["-S"] or prog == "sysctl" and any(w == "-w" or "=" in w for w in words) \
                or prog == "mount" and len(words) > 1 or prog == "dscl" and re.search(r"-(?:create|append|delete|passwd|change|merge)", " ".join(words)):
            self.add(level, "privilege", "%s changes users, rights, mounts or the kernel of this machine" % prog,
                     fix="Ask the user to run that step.")
        line = " ".join(words)
        if (prog.startswith("mkfs") or prog in DISKS and not only_shows(prog, words)) and words not in (["--help"], ["--version"], ["-V"], ["-h"]) \
                or prog == "hdparm" and re.search(r"--(?:security-erase|sanitize|trim-sector|write-sector|repair-sector|make-bad-sector|fwdownload)", line) \
                or prog == "diskutil" and re.search(r"(?i)\b(?:erase\w*|partitionDisk|secureErase|zeroDisk|randomDisk|delete\w+)\b", line) \
                or prog == "cryptsetup" and re.search(r"\b(?:luksFormat|luksErase|erase|reencrypt|luksKillSlot|luksRemoveKey)\b", line) \
                or prog == "nvme" and {"format", "sanitize", "delete-ns", "write-zeroes", "write-uncor", "dsm"} & set(words):
            self.add("deny", "destroy-critical", "%s rewrites a disk" % prog)

    def p_docker(self, run, reader):
        text = " ".join(run.words())
        if re.search(r"--privileged\b|--pid[= ]host|docker\.sock|(?:-v|--volume)[= ]?/:|--mount[= ]\S*source=/,|--cap-add[= ]?(?:ALL|SYS_ADMIN)",
                     text):
            self.add(self.ctx.policy.commands_privilege_escalation, "privilege",
                     "This gives a container control over the whole machine")
        shared = re.findall(r"(?:^|\s)(?:-v|--volume)[= ]?([^:\s]+):", text) + re.findall(r"\b(?:source|src)=([^,\s]+)", text)
        self.whole_home([Arg(t) for t in shared if t.startswith(("/", "~", "."))], reader.cwds)
        self.image(run)

    p_podman = p_nerdctl = p_docker

    # -- other agents --------------------------------------------------------------
    def p_claude(self, run, reader):
        text, words = " ".join(run.words()), [w.text for w in positional(run.args, "ns", CLAUDE_VALUES)]
        verb, part = words[0] if words else "", next((words[n:] for n, w in enumerate(words) if w in ("mcp", "plugin", "plugins", "config", "project")), [])
        starts = run.pipe_from or run.reads or run.stdin or verb and verb not in CLAUDE_COMMANDS or any(" " in w for w in words) \
            or re.search(r"(?:^| )(?:-p|--print|--bg|--background)(?: |$)", text)             # without a terminal, any prompt starts it
        if re.search(r"dangerously-skip-permissions|bypassPermissions|disableAllHooks|--(?:bare|safe-mode|restricted)\b", text) or \
                self.without_guard(run, reader if starts else None) or \
                {"HOME", "CLAUDE_CONFIG_DIR", "CLAUDE_CODE_SIMPLE", "CLAUDE_CODE_SAFE_MODE", "CLAUDE_CODE_RESTRICTED"} & set(run.env):
            self.add("deny", "self-tamper", "This starts another agent without the guard")
        elif part and part[0].startswith("plugin") and {"disable", "uninstall", "remove", "rm"} & set(part) and (
                any(w.partition("@")[0] == "sentinel" for w in part) or len(self.ctx.guard) > 1 and re.search(r" (?:-a|--all)\b", text)):
            self.add("deny", "self-tamper", "This switches SENTINEL off", fix="A person can do that in a terminal.")
        elif verb in ("import", "purge") or any(w in CLAUDE_CHANGES or w.startswith("add") for w in part):
            self.ask_command("settings-change", "This changes which tools, plugins or settings the agent has")
        elif starts:
            self.ask_command("sub-agent", "This starts another agent from the command line")

    def without_guard(self, run, reader):
        """Do --setting-sources, --settings or the folder that it starts in leave out the settings that start SENTINEL, or switch it off?"""
        ctx = self.ctx
        files = {"user": places.config_dir(ctx.home) + "/settings.json", "project": ctx.project + "/.claude/settings.json",
                 "local": ctx.project + "/.claude/settings.local.json"}
        holds = {name for name, path in files.items() if path in self.guarded} or {"project" if is_within(ctx.guard[0], ctx.project) else "user"}
        if reader and "user" not in holds and any(c is None or places.ends(c) != places.both_forms(ctx.project)[-1:] for c in run.cwds or reader.cwds):
            return True                                      # Claude Code reads a project's settings only in exactly that folder
        for value in option_values(run.args, "", "setting-sources"):
            if not holds & set(re.split(r"[,\s]+", value.text)):
                return True
        for value in option_values(run.args, "", "settings"):
            path = self.absolute(value.text)
            text = value.text if "{" in value.text else self.drafts[path] if path in self.drafts else read_text(path)
            if re.search(r'disableAllHooks|"sentinel@[^"]*"\s*:\s*false', text or ""):
                return True
            if not text:
                self.ask_command("settings-change", "This starts another agent with settings that SENTINEL cannot read")
        return False

    def other_agent(self, run, prog):
        words = run.words()
        if not words or words[0] in ("--version", "--help", "-h", "-V", "login", "logout", "help"):
            return
        if re.search(r"--(?:yolo|dangerously-\S+|full-auto|yes-always|allow-all-tools)\b|(?:^|\s)-y(?:\s|$)", " ".join(words)):
            self.add("deny", "self-tamper", "This starts another agent without the guard")
        else:
            self.ask_command("sub-agent", "This starts another agent from the command line, and SENTINEL does not watch it")

    # -- credentials that a program prints ------------------------------------------
    def prints_secrets(self, run, prog, reader):
        line = " ".join([prog] + [one_word(w) for w in run.words()])
        if PRINTS_SECRETS.match(line):
            self.secrets_read.append("the credentials that %s prints" % prog)
            self.ask_command("secret-file", "This prints credentials (%s)" % clean(line, 60),
                             "Let the program that needs the credential read it itself.")
        words, fed = [a.text for a in run.args], run.stdin or ""
        if prog == "printenv":
            names = [w for w in words if not w.startswith("-")]
        elif prog in ("dotenv", "dotenv-cli", "dotenvx"):                 # dotenv get NAME, dotenv -e .env -p NAME
            said = [a.text for a in positional(run.args, "fe", ("file", "env-file"))]
            names = said[1:2] if said[:1] == ["get"] else [v.text for v in option_values(run.args, "p", "")]
        elif prog in ("jq", "yq", "gojq"):
            names = [name for w in words for name in OF_JQ.findall(w)]
        elif prog in ("echo", "printf"):
            names = SHOWN.findall(" ".join(t for a in run.args if a.dynamic for t in a.texts)) + OR_ELSE.findall(self.command or "")
            names += COUNTED.findall(self.command or "")
        elif prog in SAYS_AGAIN:                     # a path or a date in a variable is no secret, whatever file it comes from
            said = "" if prog == "expr" and not re.search(r"\\\(|^\S+$", " ".join(words)) else " ".join(w for w in words if prog != "date" or w[0] == "+")
            names = [name for name in SHOWN.findall(said) if secret_name(name)]
        else:                                        # <<'EOF' keeps a $NAME as it is
            names = SHOWN.findall(fed) if prog in PRINTERS and "$" in fed and not re.search(r"(?<!<)<<(?!<)-?\s*['\"\\]", self.command or "") else []
        if names and on_screen(run, reader):
            self.shows_variables(names)

    def shows_variables(self, names, what="This"):
        """Ask about the first of these variables whose value nobody should see: it is a secret by its name, or comes from a .env file."""
        for name in [n for n in dict.fromkeys(names) if n not in OF_THE_SHELL]:
            file = next((p for p in self.loaded if may_hold(p, name)), None)
            if secret_name(name):
                return self.ask_command("env-dump", "%s prints %s, a secret by its name" % (what, clean(name, 60)),
                                        'To see whether it is set: [ -n "$%s" ] && echo set' % clean(name, 60))
            if file:
                return self.ask_command("secret-file", "%s prints a variable after %s was loaded" % (what, clean(nice_path(file, self.ctx), 60)))
        return None

    # -- protections, services, tunnels, databases -------------------------------------
    def controls(self, run, prog, reader):
        """Turning protections off, starting things that outlive the task, opening tunnels."""
        words = [w.text for w in positional(run.args)]
        line = " ".join([prog] + [one_word(w) for w in run.words()])
        if re.match(r"ufw .*disable|iptables .*(?:-F|--flush)|nft flush|setenforce 0|spctl --(?:master|global)-disable|csrutil disable", line) \
                or prog in ("systemctl", "service") and re.search(r"\b(?:stop|disable|mask)\b", line) and re.search(
                    r"firewall|ufw|auditd|falco|crowdsec|fail2ban|clam|defender|apparmor|selinux|osquery|wazuh", line) \
                or UNCHECKED.match(line):
            self.ask_command("control-off", "This turns a protection off")
        if SOURCES.match(line):
            self.ask_command("settings-change", "This changes where packages come from")
            self.to_urls([Arg(re.sub(r"^[^=]*=(?=\w+://)", "", a.text), a.dynamic) for a in run.args if "://" in a.text], "exec")
        if GRANTS.match(line):
            self.ask_command("access-grant", "This changes who or what has access (%s)" % clean(line, 60))
        if prog in ("crontab", "at", "batch") and not any(a.text == "-l" or a.text == "-c" and prog == "at" for a in run.args) \
                and (run.args or run.pipe_from or run.stdin or run.reads) or LASTS.match(line):
            self.ask_command("persistence", "This starts something that keeps running after the task")
        if prog in ("ngrok", "cloudflared", "lt", "localtunnel", "bore", "zrok") and words or prog == "tailscale" and {"funnel", "serve"} & set(words) \
                or prog == "ssh" and any(re.match(r"-[A-Za-z]*R", a.text) for a in run.args):
            self.ask_command("tunnel", "This opens this machine to the internet")
        if prog in ("shutdown", "reboot", "halt", "poweroff"):
            self.ask_command("destroy", "This turns the machine off")
        if prog in ("pkill", "killall", "kill") and "sentinel" in " ".join([line] + [" ".join(r.words()) for r in run.subs]):
            self.add("deny", "self-tamper", "This stops SENTINEL's own program")
        if prog in DATABASES:
            texts = databases.told(run)[:-1]
            self.changes_data(texts + ["\n".join(texts)], prog)
            self.changes_data([run.stdin or ""] + [" ".join(r.words()) for r in run.feeds() if r.prog in ("echo", "printf")], prog, run, reader)
        if prog in ("dropdb", "mysqladmin") and (prog == "dropdb" or "drop" in words):
            self.ask_command("data-loss", "This deletes a database")
        self.serves_files(run, prog, reader)

    def changes_data(self, texts, prog, run=None, reader=None):
        """`run`: the client that gets these texts as a script. One for a database on this machine may drop a table and create it again."""
        if any(deletes_data(t, prog, run is not None and databases.is_here(run, self.environment_of(run, reader))) for t in texts):
            self.ask_command("data-loss", "This deletes data from a database")

    def environment_of(self, run, reader):
        """What a variable may hold in the environment of this program: a function that gives the texts."""
        reader = reader or self.reader
        return lambda name: run.env[name].texts if name in run.env else reader.env.get(name, []) if reader else []

    def serves_files(self, run, prog, reader):
        """A web server for a folder hands out whatever is in it."""
        folder = None
        kind, words = told(prog, run.args) if prog == "python" else ("", [])
        if kind == "module" and words and words[0].text in ("http.server", "SimpleHTTPServer"):
            folder = option_value(whole_options("http.server", words[1:]), "d", "directory", "bp") or Arg(".")
        elif prog == "php" and option_value(run.args, "S", "", "dtcz") is not None:
            folder = option_value(run.args, "t", "", "dScz") or Arg(".")
        elif prog in ("http-server", "serve", "live-server"):
            folder = next(iter(positional(run.args, "pal")), Arg("."))
        if folder is None:
            return
        for cwd in reader.cwds:
            p = self.absolute(folder.text, cwd or NOWHERE)
            if is_within(self.ctx.home, p) or places.is_store(p) or os.path.basename(p) == ".ssh":
                self.ask_command("tunnel", "This serves everything in %s over the network, credentials included" % clean(p, 60))
                return
