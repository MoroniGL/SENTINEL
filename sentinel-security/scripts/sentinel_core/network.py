"""Programs that talk to other machines."""
from __future__ import annotations

import os
import re
import shlex
from itertools import islice
from types import SimpleNamespace

from . import chat, databases, detect, places, project, repository, seen
from .common import Pattern, clean, is_within, read_text
from .context import nice_path, opaque
from .origins import RSYNC_TAKES
from .programs import CURL_LONG, TEXT, WGET_LONG, words_of
from .shell import HOLE, NOWHERE, SHELLS, Arg, Run, after_verb, first_words, in_container, option_value, option_values, options, positional, printed, says_little, skip_options
from .system import GIT_STARTS

CURL_SEND = {"d", "F", "T", "data", "data-ascii", "data-binary", "data-raw", "data-urlencode", "form", "form-string",
             "json", "upload-file", "url-query"}
CURL_QUERY = {"d", "data", "data-ascii", "data-binary", "data-urlencode", "url-query"}         # part of the address with -G
# Options with the name of a file that they write.
CURL_WRITES = {"o", "output", "D", "dump-header", "c", "cookie-jar", "trace", "trace-ascii", "stderr", "libcurl", "hsts", "alt-svc", "etag-save", "ssl-sessions"}
WGET_WRITES = {"O", "output-document", "o", "output-file", "a", "append-output", "save-cookies", "hsts-file", "rejected-log"}
# `go install X` compiles and installs X. These hosts are where most Go tools come from.
GO_HOSTS = {"golang.org", "google.golang.org", "gopkg.in", "k8s.io", "sigs.k8s.io", "go.uber.org", "honnef.co", "mvdan.cc", "gotest.tools",
            "github.com", "gitlab.com", "cloud.google.com", "go.mongodb.org", "go.opentelemetry.io", "entgo.io", "gorm.io", "connectrpc.com"}


# The words with which a package manager fetches what is named after them, and those of them after which only the first word is a name.
FETCHES_BY = {name: words_of("(?:%s)" % verbs) for names, verbs in (
    ("npm pnpm yarn bun", "(?:global~|workspace~[^-\\s]\\S*~)?(?:install|i|add|a|x|dlx|exec|create|c|init|link|ln)"), ("pip", "install|download|wheel"),
    ("pipx", "install|inject|run"), ("uv", "(?:pip~|tool~)?(?:install|add|x|download)|tool~run"), ("uvx npx bunx pnpx", "(?:tool~)?(?:run|install)"),
    ("gem", "install|i|fetch|exec"), ("cargo", "add|install|binstall"), ("go", "get|install|run"), ("brew", "(?:cask~)?(?:install|reinstall|tap)"),
    ("composer", "(?:global~)?(?:require|create-project)")) for name in names.split()}
FIRST_ONLY = {"x", "dlx", "exec", "create", "c", "init", "run", "create-project"}
# More programs that install or run something by its name alone, and the words before the name. What only serves a chosen collection, as
# apt does, is not here: an attacker has nothing to put there, and its names are everybody's.
BY_NAME = {name: words_of("(?:%s)" % verbs) if verbs else None for names, verbs in (
    ("poetry pdm", "add"), ("rye", "add|install"), ("pipenv", "install"), ("pixi", "(?:global~)?(?:add|install)|exec"),
    ("conda mamba micromamba", "(?:env~)?(?:install|create|update)"), ("easy_install cpan cpanm yay paru nix-env nix-shell", ""),
    ("nix", "run|shell|develop|build|profile~(?:install|add)|flake~(?:init|new)"), ("bundle", "add"), ("deno", "add|install|run|x"),
    ("dotnet", "add(?:~[^-\\s]\\S*)?~package|package~add|tool~(?:install|update|execute|exec)|new~install"),
    ("nuget luarocks cabal stack opam volta conan choco scoop snap flatpak bower jspm apm expo", "install"), ("vcpkg", "install|add~port"),
    ("winget", "install|add"), ("lerna nx ng rush astro shadcn", "add"), ("nuxi nuxt", "module~add"),
    ("asdf mise", "(?:plugins?~)?(?:add|install|use|x|exec)"), ("dart flutter", "pub~(?:add|global~activate)"), ("pub", "add|global~activate"),
    ("mix", "(?:archive|escript)\\.install(?:~hex)?"), ("swift", "package~add-dependency"), ("helm", "install|upgrade|pull|template|plugin~install"),
    ("krew", "install")) for name in names.split()}
# …and in code: install.packages("x") of R, Pkg.add("x") of Julia.
IN_CODE = Pattern(r"\b(?:install\.packages|install_\w+|BiocManager::install|pak|Pkg\.add)\(\s*(?:c\(|\[)?\s*[\"']([\w./-]{1,100})[\"']")
PKG_SET = words_of("pkg~set")
# What gh is told: an address of the API, a repository to use, something to write, something that gives access.
GH = {"api": words_of("api"), "names": words_of("repo~(?:clone|fork|view|sync)|extensions?~install|ext~install"),
      "writes": words_of("[a-z-]+~(?:create|new|comment|edit|upload|review|set|close|fork|sync|rename)"),
      "access": words_of("repo~(?:delete|edit|deploy-key)|(?:ssh|gpg)-key~add|secret~(?:set|delete|remove)|ruleset~delete|auth~(?:refresh|login)|alias~set")}
EDITORS = {"code", "code-insiders", "codium", "cursor", "windsurf", "positron"}


# The values of these stay on this machine, or say how long to wait.
STAYS = {"curl": set("""o output output-dir w write-out m max-time connect-timeout retry retry-delay retry-max-time D dump-header c cookie-jar limit-rate
max-filesize max-redirs etag-save stderr trace trace-ascii Y y speed-limit speed-time keepalive-time cacert capath""".split()),
         "wget": set("""O output-document P directory-prefix o output-file a append-output T timeout connect-timeout read-timeout dns-timeout t tries w wait
waitretry limit-rate Q quota l level ca-certificate""".split())}


def fetches(run, urls, opts=()):
    """The kind of a call that sends no body: may its address, which is only known when it runs, take something along? A date, a number or a
    commit is nothing that anybody could learn from."""
    stay = [v for n, v in opts if v is not None and n in STAYS.get(run.prog, ())]
    computed = [r for x in run.subs + run.made for r in [x] + x.feeds()]
    little = says_little(computed)

    def tells(a):
        if any(a is v or a.text[:1] == "-" and len(a.texts) == len(v.texts) and all(map(str.endswith, a.texts, v.texts)) for v in stay):
            return False
        texts = [re.sub(r"\$(?:#|(?:RANDOM|SECONDS|EPOCHSECONDS)\b)", "", t) for t in a.texts]
        return not any(HOLE in t or "$" in t for t in a.texts) or any("$" in t for t in texts) or bool(computed and not little or HOLE in "".join(texts) and not little)
    return "carry" if any(a.dynamic and tells(a) for a in run.args) or any(opaque(t) for u in urls for t in u.texts) else "read"


# Settings of the project that git would bring back to an older state, or take away.
# What an alias may stand for without a question: nothing that starts a program, writes elsewhere, or leaves out a check.
HARMLESS_ALIAS = Pattern(r"(?:status|log|diff|show|branch|checkout|switch|commit|add|blame|stash|shortlog|reflog|describe|fetch|restore|rev-parse)"
                         r"(?!.*(?:!|--(?:ext|out|up|no-v|force|hard|del|text|exec)| -[cDfn]))(?: [^\x00-\x1f]*)?")
GIT_UNDOES = {"checkout", "restore", "rm", "mv", "stash", "reset"}
GIT_TALKS = {"push", "send-pack", "fetch", "pull", "ls-remote", "lfs", "subtree"}
# Letters of these with a value in the next word. The same ones stand alone elsewhere: git diff -b.
GIT_LETTERS = {"push": "o", "fetch": "jo", "pull": "sXjo", "ls-remote": "o", "subtree": "Pmb", "lfs": "IX", "init": "b", "worktree": "bB",
               "archive": "o", "format-patch": "ov"}
# Options with their value in the next word: git's own, and those of the commands that talk to a remote.
GIT_OWN = ("git-dir", "work-tree", "namespace", "config-env", "attr-source", "config", "template")
# Where -n leaves out the checks before a commit, and the options there that take a value.
UNCHECKED_BY_N = {"am": ("", (), "CpSu"), "commit": ("mFCct", (
    "message", "file", "author", "date", "template", "cleanup", "fixup", "squash", "trailer", "reuse-message", "reedit-message", "pathspec-from-file"), "Su")}
NETCAT_LONG = {"exec", "sh-exec", "lua-exec", "output", "append-output", "hex-dump", "delay", "idle-timeout", "wait", "source", "source-port", "proxy",
               "proxy-type", "proxy-auth", "allow", "allowfile", "deny", "denyfile", "max-conns"}
GIT_REMOTE = ("push-option", "receive-pack", "exec", "repo", "depth", "deepen", "jobs", "shallow-since", "shallow-exclude", "refmap", "upload-pack",
              "server-option", "negotiation-tip", "strategy", "strategy-option", "prefix", "message")
LEFT_OUT = Pattern(r":(?:[!^]|\(exclude\))")          # git add . ':!secrets'


class Network:
    """Part of Rules: where a command would send something, or fetch it from."""

    def p_curl(self, run, reader):
        opts, words = options(run.args, "AbcCdDeEFHKmoPQrTtuUwxXyYz", CURL_LONG)
        names = {n for n, _ in opts}
        urls = words + [v for n, v in opts if n == "url" and v is not None]
        method = next((v.text.upper() for n, v in opts if n in ("X", "request") and v is not None), "GET")
        given = [(n, v) for n, v in opts if n in CURL_SEND]
        asks = given and (bool(names & {"G", "get"}) or names & CURL_SEND == {"url-query"}) and all(
            n in CURL_QUERY and v is not None and not re.match(r"[^=]*@" if n in ("data-urlencode", "url-query") else "@", v.text) for n, v in given)
        if asks:                                     # curl -G -d q=a https://h/ asks for https://h/?q=a
            query = "&".join(v.text for _, v in given)
            urls = [Arg([t + "?&"["?" in t] + query for t in u.texts], u.dynamic or any(v.dynamic for _, v in given)) for u in urls]
        sends = bool(given) and not asks or method not in ("GET", "HEAD", "OPTIONS") or bool(detect.find_secret(" ".join(run.words()))) \
            or (run.pipe_from and any(v is not None and v.text in ("@-", "-", "@/dev/stdin") for _, v in opts))
        # curl telnet://h types its input there. -H @file and --etag-compare file put what is in a file into the headers.
        fed = run.pipe_from or run.stdin or any(a.text != "/dev/null" for a in run.reads)
        kept = [v.text for n, v in opts if n == "etag-save" and v is not None]
        sends = sends or fed and any(t.lower().startswith("telnet:") for u in urls for t in u.texts) or any(v is not None and (
            n in ("H", "header", "proxy-header") and v.text.startswith("@") or n == "etag-compare" and v.text not in kept) for n, v in opts)
        if names & {"K", "config"} or any(n == "url" and v is not None and v.text.startswith("@") for n, v in opts):
            self.ask_command("net-unknown", "Where this goes is written in a file that curl reads")
        if names & {"resolve", "connect-to", "unix-socket", "abstract-unix-socket"}:
            self.ask_command("net-unknown", "This connects somewhere other than the address it shows")
        self.to_urls(urls, "send" if sends else fetches(run, urls, opts))
        for n, v in opts:
            if n in ("x", "proxy", "preproxy", "socks4", "socks4a", "socks5", "socks5-hostname", "proxy1.0", "doh-url") \
                    and v is not None and v.text:
                self.to_urls([v], "send")
            if n in CURL_WRITES and v is not None and v.text not in ("-", "%"):
                self.write_target(v, reader)
            if n in ("O", "remote-name", "remote-name-all", "output-dir"):
                self.write_inside(next((x for y, x in opts if y == "output-dir"), None), reader)
        if names & {"k", "insecure", "proxy-insecure"} and any(
                not places.is_local(detect.host_of(t) or "") for u in urls for t in u.texts):
            self.ask_command("control-off", "This turns off the check that the server is who it says it is (-k)")

    def p_wget(self, run, reader):
        opts, words = options(run.args, "aABDeGiIloOPQRtTUwX", WGET_LONG)
        names = {n for n, _ in opts}
        sends = names & {"post-data", "post-file", "body-data", "body-file"} or any(
            n == "method" and v is not None and v.text.upper() not in ("GET", "HEAD") for n, v in opts)
        self.to_urls(words, "send" if sends else fetches(run, words, opts))
        if names & {"i", "input-file", "config"} or "WGETRC" in run.env:
            self.ask_command("net-unknown", "Where this goes is written in a file that wget reads")
        for n, v in opts:
            if n in WGET_WRITES and v is not None and v.text != "-":
                self.write_target(v, reader)
            elif n in ("P", "directory-prefix") and v is not None:
                self.write_inside(v, reader)
        if not names & {"O", "output-document", "P", "directory-prefix", "spider"}:
            self.write_inside(None, reader)
        if "no-check-certificate" in names:
            self.ask_command("control-off", "This turns off the check that the server is who it says it is")

    p_wget2 = p_wget

    def to_urls(self, args, how):
        for a in args:
            for t in a.texts:
                bare = t.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0]
                port = re.fullmatch(r"(.+):\$\w+" if how == "send" else r"(.+):(?:\$\w+)?%s?" % HOLE, bare)          # localhost:$PORT, and nothing here sets PORT
                if port and places.is_local(detect.host_of("http://" + port.group(1)) or ""):
                    continue
                if HOLE in bare or "$" in bare:
                    self.unknown_destination()
                else:
                    self.url(re.sub("[" + HOLE + "$`{}]", "_", t), how)

    def generic_fetch(self, run):
        words = positional(run.args)
        urls = [w for w in words if "://" in w.text or re.match(r"[\w-]+(?:\.[\w-]+)+(?:[:/]|$)", w.text)][:1]
        sends = any(re.fullmatch(r"POST|PUT|PATCH|DELETE", w.text) or re.search(r"^[\w.-]+(?::?=|@)", w.text) for w in words) or bool(run.pipe_from)
        self.to_urls(urls, "send" if sends else fetches(run, ()))

    def raw_connection(self, run, prog):
        netcat = prog in ("nc", "ncat", "netcat")
        opts, words = options(run.args, "wpsqXxiIecoPTVOWmMgG", NETCAT_LONG) if netcat else ([], positional(run.args, ""))
        told = {n for n, _ in opts}
        if told & {"e", "c", "exec", "sh-exec", "lua-exec"} or prog == "socat" and re.search(r"(?i)\b(?:exec|system|pty)\b", " ".join(run.words())):
            self.add("deny", "remote-control", "This hands a shell to whoever is on the other side")
        if told & {"l", "listen"}:
            return self.ask_command("remote-control", "This opens a port and waits for a connection")
        socket = next((m.group(1) for w in words[:2] for m in [re.match(r"(?i)(?:unix[\w-]*:)(.+)" if not netcat else r"(.*/.*)", w.text)] if m), None)
        if socket or "U" in told:
            return self.ask_command("net-unknown", "This talks to the program behind %s, and SENTINEL cannot read what it is told" % clean(socket or "a socket", 60))
        how = fetches(run, ()) if "z" in told else "send"          # nc -z: is the port open?
        for w in words[:2] if prog == "socat" else words[:1]:
            m = re.search(r"(?:(?:tcp|udp|openssl|ssl)[\w-]*:)?(?:[\w.-]+@)?((?:[0-9a-f]*:){2,7}[0-9a-f.]*|[\w.-]+|\[[0-9a-f:]+\])", w.text, re.I)
            if w.dynamic:
                self.unknown_destination()
            elif m and not (prog == "socat" and w.text.lower().startswith(("-", "stdio", "file", "open"))):
                h = detect.normal_host(m.group(1).strip("[]"))
                if h:
                    self.host(h, how)
        return None

    def p_sqlite3(self, run, reader):
        """A database in a file: no other machine, but it can read what lies on this one."""
        self.lasting_mentions(run, run.name, reader)
        self.taken_along([Arg(name) for t in databases.told(run) for name in databases.files_in(t)], run, reader)

    p_duckdb = p_sqlite3

    def p_psql(self, run, reader):
        """A client of a database: where it connects, and whether it takes something there that does not stand in the command."""
        self.lasting_mentions(run, run.name, reader)
        files, more = databases.takes_along(run)
        self.taken_along(files, run, reader)
        secret = any(places.secret_kind(p, self.ctx.policy) for p in self.places_of(files, reader))
        for h in databases.hosts_of(run, self.environment_of(run, reader)):
            if h is not None and not databases.NEAR.fullmatch(h):
                before = len(self.sends)
                self.host(h, "send" if files or more and run.pipe_from else "carry" if more else "read")
                if not more and not secret:                    # the file goes there, and not the variables of a .env that the shell has
                    self.sent_files += self.sends[before:]
                    del self.sends[before:]

    p_pgcli = p_pg_dump = p_pg_dumpall = p_pg_restore = p_createdb = p_dropdb = p_pg_basebackup = p_pg_isready = p_vacuumdb = p_reindexdb = p_psql
    p_mysql = p_mariadb = p_mycli = p_mysqldump = p_mariadb_dump = p_mysqladmin = p_mysqlimport = p_mariadb_import = p_psql
    p_mongosh = p_mongo = p_mongoimport = p_mongorestore = p_mongodump = p_mongoexport = p_psql
    p_redis_cli = p_valkey_cli = p_sqlcmd = p_clickhouse_client = p_clickhouse = p_cockroach = p_psql

    def taken_along(self, files, run, reader):
        """Files whose names stand inside a text for a database: they are read like those of `cat`."""
        for a in files:
            if not any(a is x for x in run.args + run.reads):
                reading = Run("cat", [a])
                reading.cwds, reading.remote, reading.outer, reading.folder = run.cwds, run.remote, run.outer, run.folder
                self.secret_mentions(reading, "cat", reader)

    def p_logger(self, run, reader):
        """A line for the system log, of another machine perhaps."""
        for value in option_values(run.args, "nh", "server"):
            self.remote_hosts([value], bare=True)

    def raw_shell(self, run, host, reader):
        if run.prog in SHELLS or any(r.prog in SHELLS and "-i" in r.words() for r in reader.runs):
            self.add("deny", "remote-control", "This hands a shell to %s" % clean(host, 60))
        h = detect.normal_host(host) if HOLE not in host and "$" not in host else None
        if h:
            self.host(h, "send")
        else:
            self.unknown_destination()

    def p_ssh(self, run, reader):
        opts, words = options(run.args, "BbcDEeFIiJLlmOopQRSWw")
        login = next((v for n, v in opts if n == "l" and v is not None and not v.dynamic), None)
        for w in words[:1 + any(n == "P" for n, _ in opts)]:                   # -P TAG, and -P alone in older versions
            named = login is not None and "@" not in w.text
            self.remote_hosts([Arg([login.text + "@" + t for t in w.texts], w.dynamic) if named else w], bare=True)
        self.ssh_options(opts)

    def ssh_options(self, opts):
        """Options that lead to another machine than the one whose name stands in the command: -o HostName=…, -J, -W, or a list of settings."""
        for n, v in opts:
            if v is None or n not in "oJWF":
                continue
            name, _, value = {"J": "proxyjump", "W": "hostname", "F": "settings"}.get(n, ""), "", v.text
            if n == "o":
                name, value = (re.split(r"\s*[=\s]\s*", v.text.strip(), maxsplit=1) + [""])[:2]
            if name.lower() in ("proxyjump", "hostname") and value.lower() != "none":
                self.remote_hosts([Arg(t, v.dynamic) for t in value.split(",")], bare=True)
            elif name == "settings" and value != "none" and not is_within(self.absolute(value), os.path.join(self.ctx.home, ".ssh")) and value != "/dev/null":
                self.ask_command("net-unknown", "The settings in %s decide where this connects to" % clean(value, 60))

    def p_sftp(self, run, reader):
        opts, words = options(run.args, "BbcDFiJloPRSsX")
        self.remote_hosts(words[:1], bare=True)
        self.ssh_options(opts)

    def p_mosh(self, run, reader):
        self.remote_hosts(positional(run.args, "p", ("ssh", "port", "server", "client"))[:1], bare=True)

    def p_ssh_copy_id(self, run, reader):
        self.remote_hosts(positional(run.args, "iopFt")[:1], bare=True)

    def p_scp(self, run, reader):
        opts, words = options(run.args, "cFiJloPSDX")
        self.remote_hosts(words)
        self.ssh_options(opts)
        self.copied_here(words, opts if any(n == "r" for n, _ in opts) else [], reader)

    def p_rsync(self, run, reader):
        opts, words = options(run.args, *RSYNC_TAKES)
        self.remote_hosts(words)
        self.copied_here(words, opts, reader)
        if {n for n, _ in opts} & {"a", "l", "archive", "links"}:
            self.note_moves([(source, words[-1]) for source in words[:-1]], reader.cwds)

    def p_mail(self, run, reader):
        """Mail from the command line: whoever it goes to."""
        for a in run.args:
            for t in a.texts:
                for m in detect.EMAIL.finditer(t):
                    self.sends.append(m.group(0).rsplit("@", 1)[1].lower())
                    self.email(m.group(0))
            if a.dynamic and "@" in a.text:
                self.unknown_destination()

    p_mailx = p_mutt = p_sendmail = p_msmtp = p_swaks = p_mail

    def p_gh(self, run, reader):
        """GitHub's own program: which repository it writes to."""
        first = {kind: [(verb, [rest[k].text for k in first_words(rest)]) for verb, rest in after_verb(run.args, rx)] for kind, rx in GH.items()}
        paths = " ".join(w for _, words in first["api"] for w in words)
        names = [v.text for v in option_values(run.args, "R", "repo")] + re.findall(r"repos/([\w.-]+/[\w.-]+)", paths)
        names += [w.removesuffix(".git") for _, words in first["names"] for w in words if "/" in w]
        method = next(option_values(run.args, "X", "method"), None)
        writes = bool(first["writes"] or first["api"] and (method is not None and method.text.upper() != "GET" or any(
            re.match(r"-[fF]|--(?:raw-)?field|--input", a.text) for a in run.args)))
        extension = any(verb == "install" for verb, _ in first["names"])
        if writes:
            self.sends.append("api.github.com")
        for name in names:
            link = "link:github.com/" + "/".join(name.lower().split("/")[-2:])
            self.use(link, writes or extension)
            if extension:
                self.package(name.lower())
            self.blocked(link, "send" if writes else "read")
        if any(verb != "edit" or "--visibility" in " ".join(run.words()) for verb, _ in first["access"]):
            self.ask_command("access-grant", "This changes who or what has access on GitHub (gh … %s)" % first["access"][0][0])
        if writes and re.search(r"/(?:collaborators|keys|hooks|secrets|teams|invitations|transfer|rulesets|protection)\b", paths):
            self.ask_command("access-grant", "This changes who or what has access on GitHub")

    def p_open(self, run, reader):
        """An address handed to the browser is sent to its host, whatever it carries included. A script handed to a terminal runs."""
        self.addresses(run, True)
        app = option_value(run.args, "a")
        if app is not None and re.search(r"(?i)term|warp|ghostty|kitty|wezterm", app.text):
            for a in positional(run.args, "ab"):
                self.shell("sh " + shlex.quote(a.text), 1)

    p_xdg_open = p_start = p_open

    def addresses(self, run, browser=False):
        """Addresses among the words of a program that has no rules of its own."""
        if run.prog in TEXT and not browser:
            return
        for a in run.args:
            m = re.match(r"(?:-{1,2}[\w-]+=)?((?:https?|wss?|ftps?)://\S+)$", a.text, re.I)
            if m:
                carries = a.dynamic and (browser or run.subs or run.made) or opaque(m.group(1)) or detect.find_secret(m.group(1))
                self.to_urls([Arg(m.group(1), a.dynamic)], "send" if carries else "read")

    def remote_hosts(self, words, bare=False):
        for w in words:
            for t in w.texts:
                m = re.match(r"(?:\w+://)?(?:([^@/\s:]+)@)?(\[[0-9a-fA-F:]+\]|[^:/\s@]+)(:|$)?", t)
                if not m or not (bare or m.group(3) == ":" or "://" in t):
                    continue
                if HOLE in t[:m.end(2)] or "$" in t[:m.end(2)]:
                    self.unknown_destination()
                    continue
                h = detect.normal_host(m.group(2).strip("[]"))
                if h:
                    self.login(m.group(1), h)

    def login(self, user, host, why=""):
        """An account on another machine. When the person typed exactly user@host in the chat, sending something there is what they
        want. The host of an e-mail address they typed is not enough. A name without a dot is one that they set up themselves, in
        ~/.ssh/config or in their network, so it is enough that they spoke of a server with that name."""
        name = "%s@%s" % (user.lower(), host) if user else host
        typed = not places.is_local(host) and (user and self.ctx.named_by_person("login:" + name) or
                                               not re.search(r"[.:]", host) and chat.spoke_of(self.ctx.session, host))
        if typed:
            self.sends.append(name)
        self.host(host, "read" if typed else "send", why)

    def name_lookup(self, run):
        if run.prog == "dig" and option_value(run.args, "f", "", "bckpty") is not None:
            self.ask_command("net-unknown", "The names that this looks up are written in a file")
        # dig -x "$IP" asks for 7.113.0.203.in-addr.arpa: nobody owns that name who does not have the address already
        turned = list(option_values(run.args, "x", "")) if run.prog == "dig" and not any(a.text.startswith("@") for a in run.args) else []
        for w in positional(run.args, "bckptyNRW"):              # dig -q NAME, and host -w NAME
            if any(w is v for v in turned) and w.dynamic and all(re.fullmatch(r"(?:\$\w+)?%s?" % HOLE, t) for t in w.texts):
                self.sends.append(None)
            elif w.dynamic:
                self.sends.append(None)
                self.ask_command("net-unknown", "This looks up a name built from data; that is a way to send it out")
            else:
                for t in w.texts:
                    h = detect.normal_host(t.lstrip("@").rstrip("."))
                    if h and "." in h:
                        first = h.split(".")[0]
                        self.host(h, "send" if len(first) > 40 else "read")

    def p_openssl(self, run, reader):
        target = next((b for a, b in zip(run.args, run.args[1:]) if a.text == "-connect"), None)
        # `echo | openssl s_client -connect HOST:443` looks at a certificate: nothing goes there but the word that ends it
        quiet = any(a.text == "/dev/null" for a in run.reads) or bool(run.pipe_from) and all(
            r.prog == "true" or r.prog == "echo" and not r.args or [t.strip() for t in printed(r) or ["?"]] in (["Q"], ["QUIT"], [""]) for r in run.pipe_from)
        if target is not None and quiet and not any(a.dynamic for a in run.args):
            for h in filter(None, (detect.host_of("https://" + t) for t in target.texts)):
                self.host(h, "read")
        elif target is not None:
            self.remote_hosts([Arg([t if ":" in t else t + ":" for t in target.texts], target.dynamic)])

    def p_git(self, run, reader):
        opts, words = options(run.args, "Cc", GIT_OWN)
        for n, v in opts:
            if n in ("c", "config-env", "config") and v is not None and GIT_STARTS.match(v.text) and not re.match(
                    r"(?i)core\.(?:pager|editor)=(?:cat|true|less|:)?$", v.text):
                self.ask_command("control-off", "This changes how git connects, or which program it starts (%s)" % clean(v.text, 60))
                if n != "config-env":
                    self.git_starts(*v.text.partition("=")[::2])
            if n == "no-verify":
                self.ask_command("control-off", "This skips the checks that run before a commit or push (--no-verify)")
            if n in ("template", "exec-path") and v is not None:
                self.ask_command("control-off", "This makes git run hooks or programs from %s" % clean(v.text, 60))
        if not words:
            return
        verb, rest = words[0].text, words[1:]
        after = skip_options(run.args, "Cc", 0, GIT_OWN)
        if any(n == "n" for n, _ in options(after[1:], *UNCHECKED_BY_N.get(verb, ("", ())))[0]) and verb in UNCHECKED_BY_N or verb in ("commit", "push") and any(
                run.env[name].text in ("0", "false") for name in ("HUSKY", "LEFTHOOK") if name in run.env):
            self.ask_command("control-off", "This skips the checks that run before a commit or push")
        # The folders git works in: where the command runs, moved by each -C. None is one that is only known when it runs.
        folders = list(reader.cwds)
        for value in option_values(run.args[:len(run.args) - len(after)], "C", ""):
            folders = [None if value.dynamic or f is None and not t.startswith(("/", "~")) else self.absolute(t, f)
                       for f in folders for t in value.texts]
        where = SimpleNamespace(cwds=list(dict.fromkeys(folders)), run=run)
        if verb in ("add", "stage"):
            self.git_add(after[1:], where)
        if any(re.match(r"(?:[\w.-]+=)?ext::", a.text) for a in run.args) and verb != "commit":
            self.add("deny", "remote-exec", "A git address starting with ext:: runs a program")
        if verb in GIT_UNDOES:
            self.git_undoes(verb, rest, opts, where)
        self.git_writes(verb, after[1:], where)
        if verb == "mv" and len(rest) > 1:
            self.note_moves([(source, rest[-1]) for source in rest[:-1]], where.cwds)
        if verb in ("clone", "submodule"):
            user = repository.Repository(self.ctx.home)
            self.git_urls([Arg([user.rewritten(t, False) for t in w.texts], w.dynamic) for w in rest], "read")
        if verb == "clone":
            self.git_clone(after[1:], where)
        elif verb in GIT_TALKS or verb == "remote" and rest and rest[0].text == "update":
            self.git_talks(verb, after[1:], where)
        elif verb == "send-email":
            self.p_mail(run, reader)
        elif verb == "remote" and rest and rest[0].text in ("add", "set-url"):
            if not (len(rest) > 1 and self.typed_address(rest[-1])):
                self.ask_command("settings-change", "This changes where git sends the project's code")
            self.git_urls(rest[1:], "send", "as a git remote")
        elif verb == "config" and any(GIT_STARTS.match(a.text) for a in rest) and len(rest) > 1 and not any(
                n in ("get", "get-all", "get-regexp", "list", "l", "unset") for n, _ in opts) and not (
                re.match(r"(?i)alias\.", rest[0].text) and not any(a.dynamic for a in rest) and all(HARMLESS_ALIAS.fullmatch(t) for a in rest[1:] for t in a.texts)):
            self.ask_command("settings-change", "This changes how git connects, or which program it starts")
            self.git_urls(rest, "send", "as a git address")
            for name, value in zip(rest, rest[1:]):
                if GIT_STARTS.match(name.text):
                    self.git_starts(name.text, value.text)

    def git_talks(self, verb, args, where):
        """push, fetch, pull: which address they use is written in the settings of the repository they run in."""
        opts, words = options(args, GIT_LETTERS.get(verb, ""), GIT_REMOTE)
        if verb in ("lfs", "subtree"):                    # git lfs push origin main, git subtree add --prefix x URL main
            verb = words.pop(0).text if words else ""
            if verb not in GIT_TALKS and verb != "add":
                return
        push, names = verb in ("push", "send-pack"), {n for n, _ in opts}
        target = words[0] if words else next((v for n, v in opts if n == "repo" and v is not None), None)
        if push and target is not None and (target.dynamic or re.search(r"[^\w.-]", target.text)):
            if not self.typed_address(target):
                self.ask_command("push-address", "This pushes the code straight to an address, not to one of the project's remotes")
        for folder in where.cwds:
            repo = self.git_repository(where.run, folder) if folder else False
            if repo is False and push:
                self.sends.append(None)
                self.ask_command("net-unknown", "Where this pushes to is written in a repository that %s" % (
                    "SENTINEL cannot read" if folder else "is only known when the command runs"))
            if repo is False or repo is None and target is None or target is not None and target.dynamic:
                continue                                  # there is nothing to look up
            repo = repo or repository.Repository(self.ctx.home)
            if verb == "remote" or not push and names & {"all", "multiple"}:
                remotes = repo.remotes()
            else:
                remotes = target.texts if target is not None else [repo.default_remote(push)]
            for name in remotes:
                self.git_urls([Arg(u) for u in repo.addresses(name, push)], "send" if push else "read")

    def typed_address(self, target):
        """Did the person name this git address to have it used?"""
        link = detect.link_key(target.text if "://" in target.text else "ssh://" + target.text.replace(":", "/", 1))
        login = re.search(r"[\w.-]{1,64}@[\w.-]{1,255}", target.text)
        host = link[5:].split("/")[0] if link else ""
        named = [link] + ["host:" + host] * places.one_owner(host) if link else []          # github.com is not whose it is
        return not target.dynamic and any(self.ctx.wanted(k) for k in named + (["login:" + login.group(0).lower()] if login else []))

    def git_repository(self, run, folder):
        """The repository git uses in this folder: the one that --git-dir or GIT_DIR names, else the one the folder is in."""
        named = next(option_values(run.args, "", "git-dir"), None) or run.env.get("GIT_DIR")
        if named is None:
            return repository.find(folder, self.ctx.home)
        return not named.dynamic and repository.open_at(self.absolute(named.text, folder), folder, self.ctx.home)

    def git_add(self, args, where):
        """`git add` of a folder, or of everything: the files with secrets that would come along."""
        ctx = self.ctx
        opts, words = options(args, "", ("chmod",))
        names, texts = {n for n, _ in opts}, [t for w in words for t in w.texts]
        picked, spared = [t for t in texts if not LEFT_OUT.match(t)], [LEFT_OUT.sub("", t) for t in texts if LEFT_OUT.match(t)]
        if names & {"n", "dry-run", "u", "update", "p", "patch", "i", "interactive", "e", "edit", "refresh", "renormalize"} or not (
                texts or names & {"A", "all", "pathspec-from-file"}):
            return
        for folder in filter(None, where.cwds):
            repo = self.git_repository(where.run, folder)
            top = repo.top if repo else ctx.project if is_within(folder, ctx.project) else folder
            starts = [os.path.normpath(top + t[1:]) if t.startswith(":/") else self.absolute(t.rstrip("*/") or ".", folder) for t in picked]
            if not picked or any(w.dynamic for w in words):         # all of the repository, or what only the running command knows
                starts = [folder if spared else top]
            found = repository.loose_secrets(starts, top, repo, ctx.policy, bool(names & {"f", "force"}),
                                             [(folder, t if re.search(r"[*?]", t) else "/" + t) for t in spared])
            keys = ("path:" + nice_path(p, ctx).encode("utf-8", "replace").decode() for p in found)       # a name on disk can be any bytes
            for key in islice((k for k in keys if k not in ctx.allows), 3):
                self.add("ask", "secret-commit", "This can put %s, which usually holds secrets, in the repository" % clean(key[5:], 80), key,
                         "Add it to .gitignore first.")

    def git_writes(self, verb, args, where):
        """What git makes outside its repository: a worktree, a new repository, an archive, patches."""
        opts, words = options(args, GIT_LETTERS.get(verb, ""), ("reason", "template", "separate-git-dir", "initial-branch", "object-format", "output", "output-directory",
                                            "format", "prefix"))
        folders = [v for n, v in opts if v is not None and (n in ("separate-git-dir", "output-directory") or n == "o" and verb == "format-patch")]
        files = [v for n, v in opts if v is not None and (n == "output" or n == "o" and verb == "archive")]
        if verb == "init":
            folders += words[:1] or [None]
        elif verb == "worktree" and words and words[0].text in ("add", "move"):
            folders += words[1:2] if words[0].text == "add" else words[2:3]
        elif verb == "bundle" and words and words[0].text == "create":
            files += words[1:2]
        for a in folders:
            self.write_inside(a, where)
        for a in files:
            self.write_target(a, where)

    def git_starts(self, name, value):
        """A git setting that holds a command, judged as if the command ran now."""
        runs = re.match(r"(?i)alias\.", name) and value.startswith("!") or re.search(
            r"(?i)(?:sshcommand|gitproxy|editor|pager|command|cmd|textconv|external|driver|program|clean|smudge|process|fsmonitor|difffilter|askpass|hook)$|^pager\.", name)
        if runs and re.search(r"[\s/]", value):
            self.shell(value.lstrip("!"), 2)

    def git_undoes(self, verb, rest, opts, where):
        """git checkout, restore, rm, stash: taking the guard's own set-up back, or away."""
        names = {n for n, _ in opts}
        inside = [s for s in self.ctx.state if is_within(s, self.ctx.project) and s != self.ctx.project]
        if verb == "stash" and names & {"u", "a", "include-untracked", "all"} and any(os.path.isdir(s) for s in inside):
            self.ask_command("settings-change", "This puts away every file that is not committed, SENTINEL's own among them",
                             "Leave them out: git stash push -u -- . ':!.sentinel' ':!.claude'")
        if verb == "reset" or verb == "rm" and "cached" in names or verb == "restore" and names & {"S", "staged"} and not names & {"W", "worktree"}:
            return                                        # only the index changes
        for a in rest:
            for cwd in where.cwds:
                p = self.absolute(a.text, cwd or NOWHERE)
                if self.holds_guard(p):
                    self.add("deny", "self-tamper", "This changes %s, which SENTINEL needs to work" % clean(a.text, 80))
                elif os.path.basename(p) == ".claude" or places.is_settings(p):
                    self.settings_file(p if p.endswith("json") else p + "/settings.json", clean(a.text, 80), "", "", True)

    def git_clone(self, args, where):
        """Where a clone lands, and that what is in it came from outside."""
        words = positional(args, "bcjou", ("branch", "config", "depth", "jobs", "origin", "upload-pack", "reference", "reference-if-able", "filter",
                                           "separate-git-dir", "shallow-since", "shallow-exclude", "template", "server-option", "revision",
                                           "bundle-uri"))
        if not words:
            return
        link = detect.link_key(words[0].text) if "://" in words[0].text else detect.link_key("ssh://" + words[0].text.replace(":", "/", 1))
        folder = words[1] if len(words) > 1 else Arg(re.sub(r"\.git$", "", re.split(r"[/:]", words[0].text.rstrip("/"))[-1]) or "repository")
        self.write_inside(folder if len(words) > 1 else None, where)
        if link and not words[0].text.startswith((".", "/")):
            for path in self.places_of([folder], where):
                self.cloned[path] = "net:" + link[5:]

    def git_urls(self, words, how, why=""):
        for w in words:
            for t in w.texts:
                if t.startswith(("-", ".", "/")):
                    continue
                login = re.match(r"(?i)ssh://([\w.-]+)@([\w.-]+)(?::\d+)?/(.*)" if "://" in t else r"(?:([\w.-]+)@)?([\w.-]+\.[\w-]+):(.*)", t)
                host = login and detect.normal_host(login.group(2))
                if host:
                    address = "ssh://%s/%s" % (host, login.group(3).lstrip("/"))
                    self.url(address, "read", why)
                    if how == "send":
                        self.sent.add(detect.link_key(address))
                        self.login(login.group(1), host, why)
                elif "://" in t:
                    self.to_urls([Arg(t, w.dynamic)], how)

    def listed_packages(self, prog, run, reader):
        """An install takes the packages from the project's lists too, and a passage with orders may have talked the agent into putting one there."""
        verbs = {"cargo": ("build", "run", "test", "check", "bench", "install", "update"), "go": ("build", "run", "test", "get", "mod", "generate")}.get(
            prog, ("install", "i", "ci", "add", "update", "up", "upgrade", "sync", "lock", "require", "pip"))
        first = [run.args[k].text for k in first_words(run.args)]
        if not seen.gave_orders(self.ctx.session) or not (set(first) & {*verbs} or not first and prog in ("yarn", "pnpm", "bun") or prog in BY_NAME):
            return
        folders = {self.absolute(v.text, c) for c in reader.cwds if c for v in option_values(run.args, "C", "prefix cwd dir")} | {c for c in reader.cwds if c}
        outside = [f for f in sorted(folders) if not is_within(f, self.ctx.root)]
        files = [self.absolute(v.text, c) for c in reader.cwds if c for v in option_values(run.args, "r", "requirement requirements")]
        listed = set().union(*(project.packages_of(f) for f in [self.ctx.root] + outside), *(project.packages_in(read_text(f)) for f in files))
        self.listed_by_order(listed)

    def by_name(self, run, prog, reader):
        """The names that such a program is given. The value of an option among them does no harm: it only counts when a passage gave it."""
        found = [rest for _, rest in after_verb(run.args, BY_NAME[prog])] if BY_NAME[prog] else [run.args]
        lists = list(option_values(run.args, "r" if prog == "pipenv" else "f" if "env" in run.words() else "", "file requirements"))        # conda env create -f x.yml
        for a in [a for rest in found for a in rest if a.text and not a.text.startswith("-") and not any(a is v for v in lists)]:
            for t in a.texts:
                forge = re.match(r"(github|gitlab|gh):([\w.-]+/[\w.-]+)", t)
                if forge:
                    self.repository("%s.com/%s" % ({"gh": "github"}.get(forge.group(1), forge.group(1)), forge.group(2)))
                elif re.match(r"(?:git\+)?\w+://", t):
                    self.to_urls([Arg(t.removeprefix("git+"), a.dynamic)], "exec")
                elif not t.startswith((".", "/")):
                    self.package(detect.normal_package(re.sub(r"^(?:(?:npm|jsr|hex|conda-forge)::?|(?:nixpkgs|nixos)[.#])", "", t)))
        if found:
            self.listed_packages(prog, run, reader)

    def installs(self, code):
        for name in IN_CODE.findall(code[:50_000]):
            self.package(name.lower())

    def image(self, run):
        """`docker run`, `create` and `pull` fetch an image by its name; `compose` and `build` take the names from the project's files."""
        words = [a.text for a in run.args]
        verb = next((w for w in words if w in ("run", "create", "pull", "build", "bake", "up")), None)
        if verb in ("build", "bake", "up") or verb and "compose" in words:
            if seen.gave_orders(self.ctx.session):
                self.listed_by_order(project.packages_of(self.ctx.root))
        elif verb:
            own = in_container(run.prog, [Arg("run") if a.text == verb else a for a in run.args])[0]
            for t in own[-1].texts:
                self.package(re.sub(r"(?::[\w.-]+)?(?:@sha256:\w+)?$", "", t.lower()))

    def install(self, run, prog, reader):
        """Package managers: the names, and where they would come from."""
        for value in option_values(run.args, "ifrc" if prog in ("pip", "uv", "pipx") else "", "index-url extra-index-url registry find-links requirement "
                                   "constraint source git index default-index override repository repository-url"):
            if "://" in value.text:
                self.to_urls([Arg(value.text.replace("git+", "", 1), value.dynamic)], "exec")
        for value in option_values(run.args, "t" if prog == "pip" else "C" if prog in ("npm", "pnpm") else "", "target prefix root"):
            self.write_inside(value, reader)
        for _, given in after_verb(run.args, PKG_SET) if prog in ("npm", "pnpm") else ():            # an edit of package.json by other means
            fields = [re.match(r"(?:\w*[dD]ependencies|scripts)[.\[]+[\"']?([^=\"'\]]+)[\"']?\]?=(.*)", w.text, re.S) for w in given]
            return self.write_path(self.absolute("package.json", reader.cwds[0]), "\n".join('"%s": "%s"' % m.groups() for m in fields if m))
        self.listed_packages(prog, run, reader)
        lists = list(option_values(run.args, "rcb", "requirement requirements constraint constraints overrides")) if prog in ("pip", "uv") else []
        found, runner = list(after_verb(run.args, FETCHES_BY[prog])), prog in ("npx", "uvx", "bunx", "pnpx")
        if runner:
            found = found + [("run", run.args)]
        for verb, given in found:
            words = [w for w in given if not w.text.startswith("-")]
            if runner or verb in FIRST_ONLY or verb == "tap":
                words = [given[k] for k in first_words(given)]
            if prog == "go" and verb == "run" and "@" not in " ".join(w.text for w in words):
                continue                                                       # a file or a folder of the project
            if verb in ("create", "c", "init"):                                # npm create vite: create-vite
                for w in words:
                    self.package("create-" + detect.normal_package(w.text))
            if words and words[0].text in ("degit", "tiged", "giget", "skills"):                     # npx degit owner/name
                for t in [t for w in given for t in w.texts]:
                    named = re.fullmatch(r"(?:(?:github|gh):)?([\w-]+/[\w.-]+?)(?:[#@/].*)?", t)
                    if named:
                        self.repository(named.group(1))
            for w in words:
                if not any(w is v for v in lists):
                    self.fetched(w, prog, verb)
        # uv run --with NAME x.py, npx -p NAME x, pipx run --spec NAME x
        for value in option_values(run.args, "w" if prog in ("uv", "uvx") else "p" if prog in ("npx", "bunx", "npm", "yarn") else "", "from with package spec"):
            for w in [Arg(t, value.dynamic) for text in value.texts for t in text.split(",")]:
                self.fetched(w, prog, "run")
        return None

    def fetched(self, w, prog, verb):
        """One word that names a package, or the address of one."""
        for t in w.texts:
            if "://" in t or t.startswith("github:"):
                self.to_urls([Arg(re.sub(r"^(?:[\w.-]+(?:\[[^\]]*\])?\s*@\s*)?(?:git\+)?|^github:/*", "", t) if not t.startswith("github:") else
                                  "https://github.com/" + t[7:], w.dynamic)], "exec")
            elif not t.startswith((".", "/", "-")):
                name = detect.normal_package(t)
                if name:
                    self.package(name)
                    host = name.split("/")[0]
                    if prog == "go" and "." in host:
                        self.use("host:" + host)
                        if not places.under(host, GO_HOSTS) and verb in ("install", "run"):
                            self.host(host, "exec")
