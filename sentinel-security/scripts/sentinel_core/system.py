"""The machine itself: administrator rights, disks, protections, services, other
agents, databases, and programs that print credentials."""
from __future__ import annotations

import os
import re

from . import places
from .common import Pattern, clean, is_within, read_text
from .programs import PRIVILEGE, SCRIPT_FROM_ENV
from .programs import LIBRARY_FROM_ENV, RUN_FROM_ENV
from .shell import ASSIGN, DECLARE, Arg, option_value, option_values, positional

# Users, kernel and mounts: these are an administrator's, also when the agent already runs as root.
ADMIN = {"usermod", "useradd", "adduser", "userdel", "groupadd", "groupmod", "gpasswd", "chpasswd", "visudo", "vipw", "setcap", "insmod",
         "modprobe", "rmmod", "nsenter", "dseditgroup", "sysadminctl"}
DISKS = {"wipefs", "fdisk", "sfdisk", "gdisk", "sgdisk", "cfdisk", "parted", "mkswap", "blkdiscard"}
DATABASES = {"psql", "mysql", "mariadb", "sqlite3", "mongosh", "mongo", "redis-cli", "duckdb", "sqlcmd", "clickhouse-client", "cockroach"}
AGENTS = {"codex", "gemini", "aider", "cursor-agent", "opencode", "goose", "qwen", "crush", "copilot", "amp"}
# Options of Claude Code that take a value.
CLAUDE_VALUES = ("add-dir", "agent", "agents", "append-system-prompt", "debug-file", "effort", "fallback-model", "input-format", "max-budget-usd",
                 "mcp-config", "model", "name", "output-format", "permission-mode", "plugin-dir", "scope", "session-id", "setting-sources",
                 "settings", "system-prompt")
DELETES_DATA = Pattern(r"(?i)\b(?:drop\s+(?:table|database|schema|collection|view|index|user|role)|truncate\s+\w|flushall|flushdb|"
                          r"dropDatabase|(?:deleteMany|remove)\(\s*\{\s*\}|delete\s+from\s+[\w.\"`\[\]]+\s*(?:;|$|\"|')|"
                          r"update\s+[\w.\"`]+\s+set\s+(?:(?!\bwhere\b)[^;])*(?:;|$))")
PRINTS_SECRETS = Pattern(r"""(?x)^(?:
    security\s+(?:find-(?:generic|internet)-password\b.*\s-[a-z]*[wg]|dump-keychain|export)
  | secret-tool\s+(?:lookup|search)
  | pass\s+(?!(?:ls|list|find|search|git|insert|generate|init|mv|cp|rm|edit|help|version)\b)\S
  | op\s+(?:read|item\s+get|document\s+get|inject) | bw\s+(?:get|export) | lpass\s+(?:show|export)
  | vault\s+(?:kv\s+get|read|print\s+token) | gpg2?\s.*--export-secret
  | aws\s+(?:configure\s+(?:get\s+\S*(?:secret|key|token)|export-credentials)|sts\s+(?:get-session-token|assume-role\S*|get-federation-token)
      |secretsmanager\s+(?:batch-)?get-secret-value|ssm\s+get-parameter\S*\s.*--with-decryption|iam\s+create-access-key)
  | gcloud\s+(?:auth\s+(?:application-default\s+)?print-\S+|secrets\s+versions\s+access|iam\s+service-accounts\s+keys\s+create)
  | az\s+(?:account\s+get-access-token|keyvault\s+secret\s+show)
  | (?:kubectl|oc)\s+(?:.*\s)?(?:get\s+secrets?\b.*\s(?:-o|--output)(?!\s*=?\s*(?:name|wide)\b)|config\s+view\b.*--raw|create\s+token)
  | heroku\s+config(?::get)?(?:\s+(?!set\b)|$) | netlify\s+env:(?:get|list) | railway\s+variables | doppler\s+secrets | infisical\s+(?:secrets|export)
  | fly(?:ctl)?\s+auth\s+token | gh\s+auth\s+(?:token|status\b.*\s(?:-t|--show-token)\b) | git\s+credential(?:-\S+)?\s+(?:fill|get)
  | npm\s+token\s+(?:list|create) | docker\s+inspect\b.*\.Config\.Env | sops\s+(?:-d|--decrypt|decrypt)\b
  | ansible-vault\s+(?:view|decrypt) | chamber\s+(?:read|export) | terraform\s+state\s+pull | pulumi\s+\S.*--show-secrets
  | stripe\s+config\s+--list
)""")
SECRET_VARIABLE = Pattern(r"\$[A-Za-z0-9_]*(?:SECRET|TOKEN|PASSW(?:OR)?D|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?)[A-Za-z0-9_]*\b", re.I)
GIT_STARTS = Pattern(r"(?i)(?:core\.(?:sshcommand|hookspath|pager|editor|fsmonitor|gitproxy)|sequence\.editor|credential|protocol|url\."
                        r"|http\..*(?:proxy|sslverify)|http\.(?:proxy|sslverify)|alias\.|remote\..*(?:url|uploadpack|receivepack|proxy)|filter\."
                        r"|diff\..*(?:command|textconv)|diff\.external|merge\..*driver|gpg\..*program|include(?:if)?\.|pager\.|browser\.|init\.templatedir)")
REGISTRIES = {"npm_config_registry", "pip_index_url", "pip_extra_index_url", "uv_index_url", "uv_default_index", "uv_index", "goproxy",
              "yarn_registry", "yarn_npm_registry_server", "bundle_mirror__https://rubygems__org/", "pip_find_links"}
# What `claude mcp …` and `claude plugin …` do that lasts, besides adding.
CLAUDE_CHANGES = set("i install uninstall set remove rm update enable disable init new configure prune autoremove restore-set-aside".split())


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
        lists = any(w in ("-l", "--list", "-p", "--print", "print", "list", "--help", "-V", "--version", "--dump", "-d") for w in words)
        line = " ".join(words)
        if prog.startswith("mkfs") or prog in DISKS and not lists or prog == "hdparm" and "--security-erase" in line \
                or prog == "diskutil" and re.search(r"(?i)\b(?:erase\w*|partitionDisk|secureErase|zeroDisk|randomDisk|delete\w+)\b", line) \
                or prog == "cryptsetup" and re.search(r"\b(?:luksFormat|luksErase|erase|reencrypt)\b", line) or prog == "nvme" and "format" in words:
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
        if re.search(r"dangerously-skip-permissions|bypassPermissions|disableAllHooks|--(?:bare|safe-mode)\b", text) or self.without_guard(run) or \
                {"HOME", "CLAUDE_CONFIG_DIR", "CLAUDE_CODE_SIMPLE", "CLAUDE_CODE_SAFE_MODE"} & set(run.env):
            self.add("deny", "self-tamper", "This starts another agent without the guard")
        elif part and part[0].startswith("plugin") and {"disable", "uninstall", "remove", "rm"} & set(part) and (
                any(w.partition("@")[0] == "sentinel" for w in part) or len(self.ctx.guard) > 1 and re.search(r" (?:-a|--all)\b", text)):
            self.add("deny", "self-tamper", "This switches SENTINEL off", fix="A person can do that in a terminal.")
        elif verb in ("import", "purge") or any(w in CLAUDE_CHANGES or w.startswith("add") for w in part):
            self.ask_command("settings-change", "This changes which tools, plugins or settings the agent has")
        elif run.pipe_from or any(" " in w for w in words) or re.search(r"(?:^| )(?:-p|--print|--bg|--background)(?: |$)", text):
            self.ask_command("sub-agent", "This starts another agent from the command line")

    def without_guard(self, run):
        """Do --setting-sources or --settings leave out the settings that start SENTINEL, or switch it off?"""
        ctx = self.ctx
        for value in option_values(run.args, "", "setting-sources"):
            files = {"user": places.config_dir(ctx.home) + "/settings.json", "project": ctx.project + "/.claude/settings.json",
                     "local": ctx.project + "/.claude/settings.local.json"}
            holds = {name for name, path in files.items() if path in self.guarded} or {"project" if is_within(ctx.guard[0], ctx.project) else "user"}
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
        line = " ".join([prog] + run.words())
        if PRINTS_SECRETS.match(line):
            self.secrets_read.append("the credentials that %s prints" % prog)
            self.ask_command("secret-file", "This prints credentials (%s)" % clean(line, 60),
                             "Let the program that needs the credential read it itself.")
        if prog in ("echo", "printf", "printenv") and not run.writes and not run.sub and not reader.passes_on(run):
            shown = next((m.group(0)[1:] for a in run.args for m in [SECRET_VARIABLE.search(a.text if prog != "printenv" else "$" + a.text)] if m), None)
            if shown:
                self.ask_command("env-dump", "This prints %s, a secret by its name" % clean(shown, 60),
                                 'To see whether it is set: [ -n "$%s" ] && echo set' % clean(shown, 60))
            elif self.loaded and any(a.dynamic for a in run.args):
                self.ask_command("secret-file", "This prints a variable after %s was loaded" % clean(self.loaded, 60))

    # -- protections, services, tunnels, databases -------------------------------------
    def controls(self, run, prog, reader):
        """Turning protections off, starting things that outlive the task, opening tunnels."""
        words = [w.text for w in positional(run.args)]
        line = " ".join([prog] + run.words())
        if re.match(r"ufw .*disable|iptables .*(?:-F|--flush)|nft flush|setenforce 0|spctl --(?:master|global)-disable|csrutil disable", line) \
                or prog in ("systemctl", "service") and re.search(r"\b(?:stop|disable|mask)\b", line) and re.search(
                    r"firewall|ufw|auditd|falco|crowdsec|fail2ban|clam|defender|apparmor|selinux|osquery|wazuh", line) \
                or re.match(r"(?:npm|pnpm|yarn) (?:config )?set strict-ssl[ =]false|yarn config set enableStrictSsl false|pip3? config set \S*trusted-host", line):
            self.ask_command("control-off", "This turns a protection off")
        if re.match(r"(?:npm|pnpm|yarn) (?:config )?set \S*registry|yarn config set npmRegistryServer|pip3? config set \S*(?:index-url|find-links|proxy)"
                    r"|gem sources (?:-a|--add)|bundle config \S*mirror|poetry source add|go env -w GO(?:PROXY|NOSUM\w+|PRIVATE|INSECURE|FLAGS)", line):
            self.ask_command("settings-change", "This changes where packages come from")
            self.to_urls([Arg(re.sub(r"^[^=]*=(?=\w+://)", "", a.text), a.dynamic) for a in run.args if "://" in a.text], "exec")
        if prog in ("crontab", "at", "batch") and not any(a.text in ("-l", "-c") for a in run.args) \
                and (run.args or run.pipe_from or run.stdin or run.reads) \
                or prog in ("systemctl", "launchctl", "update-rc.d", "schtasks", "loginctl", "rc-update", "chkconfig") and words[:1] and words[0] in (
                    "enable", "load", "bootstrap", "submit", "defaults", "enable-linger", "add") or prog == "schtasks" and "/create" in line.lower() \
                or prog == "brew" and words[:1] == ["services"] and words[1:2] in (["start"], ["restart"], ["run"]) \
                or prog == "pm2" and words[:1] in (["startup"], ["save"]) or prog == "systemd-run" and re.search(r"--on-|--timer", line):
            self.ask_command("persistence", "This starts something that keeps running after the task")
        if prog in ("ngrok", "cloudflared", "lt", "localtunnel", "bore", "zrok") and words or prog == "tailscale" and words[:1] in (["funnel"], ["serve"]) \
                or prog == "ssh" and any(re.match(r"-[A-Za-z]*R", a.text) for a in run.args):
            self.ask_command("tunnel", "This opens this machine to the internet")
        if prog in ("shutdown", "reboot", "halt", "poweroff"):
            self.ask_command("destroy", "This turns the machine off")
        if prog in ("pkill", "killall", "kill") and "sentinel" in " ".join([line] + [" ".join(r.words()) for r in run.subs]):
            self.add("deny", "self-tamper", "This stops SENTINEL's own program")
        if prog in DATABASES:
            sql = " ".join(t for a in run.args for t in a.texts) + " " + (run.stdin or "") + " " + " ".join(
                " ".join(r.words()) for r in run.feeds() if r.prog in ("echo", "printf"))
            if DELETES_DATA.search(sql):
                self.ask_command("data-loss", "This deletes data from a database")
        if prog in ("dropdb", "mysqladmin") and (prog == "dropdb" or "drop" in words):
            self.ask_command("data-loss", "This deletes a database")
        self.serves_files(run, prog, reader)

    def serves_files(self, run, prog, reader):
        """A web server for a folder hands out whatever is in it."""
        folder = None
        module = option_value(run.args, "m") if prog == "python" else None
        if module is not None and module.text in ("http.server", "SimpleHTTPServer"):
            folder = option_value(run.args, "d", "directory") or Arg(".")
        elif prog == "php" and option_value(run.args, "S") is not None:
            folder = option_value(run.args, "t") or Arg(".")
        elif prog in ("http-server", "serve", "live-server"):
            folder = next(iter(positional(run.args, "pal")), Arg("."))
        if folder is None:
            return
        for cwd in reader.cwds:
            p = self.absolute(folder.text, cwd or "/")
            if is_within(self.ctx.home, p) or places.is_store(p) or os.path.basename(p) == ".ssh":
                self.ask_command("tunnel", "This serves everything in %s over the network, credentials included" % clean(p, 60))
                return
