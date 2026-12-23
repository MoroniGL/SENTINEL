"""Programs that start other programs, and where in their words the other one is.

Without this, `script -c 'rm -rf ~'` would look like a harmless `script`. No such
list is ever complete. So for a program that is in none of the tables, the reader
looks for a program the rules watch among its words, and judges that one too.
"""
from __future__ import annotations

import os
import re

from .common import Pattern


# What can be between two words of a command: options, each with one word at most as its value. `aws --profile prod sts get-session-token`.
BETWEEN = r"\s+(?:[-+]\S*\s+(?:[^-+\s]\S*\s+)?)*"


def words_of(pattern):
    """A pattern for whole words of a command line, with ~ between them: that is a space, and perhaps some options."""
    return Pattern("(?:%s)(?=\\s)" % pattern.replace("~", BETWEEN))


def _table(text):
    """name | short options that take a value | plain words before the program | long options that take a value.
    A line that starts with a space goes on with the one before it. After a colon: letters whose value only stands in the same word, as in
    xargs -i% or watch -dcumulative, so that the next one is never theirs."""
    out = {}
    for line in re.split(r"\n(?=\S)", text.strip()):
        name, short, skip, *long = line.split()
        out[name] = ("" if short == "-" else short, int(skip), set(long))
    return out


SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "rbash", "yash", "csh", "tcsh", "osh", "ysh", "posh", "pdksh", "oksh", "lksh"}
VERSIONED = Pattern(r"(i?python|pip|pypy|node|ruby|perl|php|lua|gcc|clang|java)[\d.]+")
# What runs code: the options that hold it, by letter and by name; other letters that take a value; subcommands before the script; letters
# whose value only stands in the same word, so that the next one is never theirs: perl -i.bak, ruby -F:.
_PYTHON, _NODE, _TSX = ("c", "", "WXm", ()), ("ep", "eval print", "rC", ("run", "watch")), ("ep", "eval print", "r", ("watch",))
PYTHONS = {"python", "pypy", "ipython", "py", "jython", "bpython", "ptpython", "micropython"}
INTERPRETERS = dict.fromkeys(SHELLS, ("", "", "oO", ())) | {
    "source": ("", "", "", ()), ".": ("", "", "", ()), "fish": ("cC", "command init-command", "dfo", ()),
    **dict.fromkeys(PYTHONS, _PYTHON), "node": _NODE, "nodejs": _NODE, "nodemon": ("", "", "wexid", ()),
    "tsx": _TSX, "vite-node": _TSX, "jiti": _TSX, "esno": _TSX, "ts-node-esm": _TSX, "swc-node": _TSX, "ts-node": ("ep", "eval print", "rPO", ()),
    "bun": ("ep", "eval print", "r", ("run", "x")), "deno": ("", "", "c", ("run", "serve", "test", "bench", "compile", "install")),
    "perl": ("eE", "", "I", (), "MmFiCDVx"), "ruby": ("e", "", "IrCXE", (), "Fix"), "php": ("rBRE", "run", "dcSt", ()), "lua": ("e", "", "l", ()),
    "osascript": ("e", "", "l", ()), "Rscript": ("e", "", "", ()), "elixir": ("e", "eval", "r", ()), "groovy": ("e", "", "", ()),
    "scala": ("e", "", "", ()), "streamlit": ("", "", "", ("run",)), "R": ("e", "", "fdg", ()),
    "octave": ("", "eval", "p", ()), "octave-cli": ("", "eval", "p", ()),
    "gnuplot": ("e", "", "", ())}
# Other languages: how many plain words may name the file with the program (`go run x.go y.go`).
LANGUAGES = {**dict.fromkeys(("julia", "raku", "guile", "racket", "luajit", "jruby", "ocaml", "runghc", "runhaskell", "ghc", "escript", "erl",
                              "swift", "kotlin", "java", "clojure", "clj", "bb", "sbcl", "tcc", "maxima", "sage", "jshell", "amm",
                              "janet", "fennel", "hy", "gosh", "qjs", "d8", "jsc", "rhino", "phantomjs", "luvit", "gorun", "yaegi", "csharp",
                              "coffee", "lsc", "rust-script", "iex", "m4"), 1),
             **dict.fromkeys(("crystal", "dart", "zig", "v", "scala-cli", "jbang", "stack", "dotnet", "kotlinc", "csi"), 2), "nim": 3, "go": 9}
LONG_VALUES = {"require", "import", "loader", "experimental-loader", "env-file", "conditions", "input-type", "config", "project", "tsconfig",
               "check-hash-based-pycs", "title", "ext", "exec", "ignore", "delay", "encoding",
               "external-encoding", "internal-encoding", "enable", "disable", "parser", "backtrace-limit", "dump", "cwd"}
# Options that name a file to run before the script.
PRELOADS = dict.fromkeys(("node", "nodejs", "bun", "tsx", "ts-node"), ("r", "require import loader experimental-loader preload"))
PRELOADS.update(ruby=("r", ""), bash=("", "rcfile init-file -rcfile -init-file"), R=("f", "file"))
# With these an interpreter only checks how the script is written.
ONLY_CHECKS = {"node": "-c|--check", "nodejs": "-c|--check", "ruby": "-c", "php": "-l|--syntax-check"}
# Modules that `python -m` starts to run the script named after them.
RUNS_SCRIPT = {"cProfile", "profile", "pdb", "trace", "runpy", "coverage", "debugpy", "IPython", "kernprof", "line_profiler", "memory_profiler",
               "viztracer", "scalene", "pyinstrument"}
WRAPPERS = _table("""
env uCSaP 0 unset chdir split-string argv0
cross-env - 0
cross-env-shell - 0
nohup - 0
nice n 0 adjustment
ionice cnpPu 0 class classdata pid pgid uid
setsid - 0
timeout ks 1 kill-after signal
stdbuf ioe 0 input output error
command - 0
builtin - 0
exec a 0
noglob - 0
nocorrect - 0
repeat - 1
time fo 0 format output
busybox - 0
toybox - 0
watch nq:d 0 interval equexit
chronic - 0
caffeinate tw 0
unbuffer - 0
chroot - 1 userspec groups
strace abeIopsSuEPUOX 0 output trace trace-path trace-fds syscall-limit string-limit env user attach detach-on columns argv0 status signal abbrev
 verbose raw read write inject fault kvm interruptible const-print-style summary-sort-by summary-syscall-overhead summary-columns
ltrace abeFlnopsSuwx 0
flock wE 1 timeout wait conflict-exit-code
setarch - 1
linux32 - 0
linux64 - 0
arch e 0
firejail - 0
fakeroot lsib 0
eatmydata - 0
taskset - 1
chrt TPD 1 sched-runtime sched-period sched-deadline
setpriv - 0 reuid regid ruid euid rgid egid groups inh-caps ambient-caps bounding-set securebits selinux-label apparmor-profile pdeathsig ptracer
 landlock-access landlock-rule seccomp-filter
prlimit p 0 pid
choom np 0 adjust pid
runcon turl 0 type user role range
systemd-run puHME 0 unit property slice uid gid setenv description working-directory on-active on-boot on-startup on-unit-active on-unit-inactive
 on-calendar host machine nice service-type path-property socket-property timer-property expand-environment
systemd-inhibit - 0 what who why mode
unshare SGRwl 0 root wd setuid setgid map-user map-group map-users map-groups propagation setgroups monotonic boottime load-interp
nsenter tSG:muinpCTUrwW 0 target setuid setgid
proot rbwqk 0
dbus-run-session - 0 config-file
xvfb-run efnpsw 0 server-num server-args error-file auth-file xauth-protocol wait
proxychains f 0
proxychains4 f 0
torsocks aPu 0
torify - 0
valgrind - 0
rlwrap CDefgHlMOPqsStwz:aApm 0
sem jS 0 jobs semaphorename
cpulimit lpeP 0 limit pid exe path
faketime - 1 date-prog
chpst uUbmdofcrte/ 0
daemonize ceElopu 0
sandbox-exec fpnD 0
xcrun - 0 sdk toolchain
entr - 0
envdir - 1
setuidgid - 1
tini pe 0
dumb-init r 0
ssh-agent aEOPt 0
""")
SETS_ENV = {"env", "cross-env", "cross-env-shell"}             # NAME=value words before the program are its environment
KEEP = {"chroot", "nsenter", "systemd-run"}                    # the wrapper itself matters to the rules too
STARTS_IN = "chdir cwd cd dir directory wd workdir working-directory"          # options with the folder in which the program starts
STARTS_IN_C = {"env", "git", "mise", "npm", "pnpm", "poetry"}                  # with these also -C
# The same columns for two programs that start others in ways of their own.
SPECIAL = _table("""
git Cc 0 git-dir work-tree namespace config-env attr-source
parallel jSIaNnLlPC 0 jobs arg-file colsep delay joblog results timeout retries tmpdir wd workdir
xargs adEILnPsJRS:iel 0 arg-file delimiter max-args max-procs max-chars process-slot-var
""")
_UV = """pwfiPC 0 with with-editable with-requirements python extra no-extra group no-group only-group env-file project directory package index
 default-index index-url extra-index-url find-links config-file cache-dir color exclude-newer resolution prerelease python-preference from"""
# The program follows one of these subcommands: name:subcommands, then the same columns as above.
RUNNERS = {name.partition(":")[0]: (name.partition(":")[2].split(","),) + row for name, row in _table("""
poetry:run CP 0 directory project
pipenv:run - 0
uv:run """ + _UV + """
hatch:run epc 0 env project config
tox:exec,e ecxf 0 conf workdir root override
pdm:run p 0 project
rye:run p 0 pyproject
pixi:run e 0 environment manifest-path
conda:run np 0 name prefix cwd
mamba:run np 0 name prefix cwd
micromamba:run np 0 name prefix cwd
bundle:exec,e,ex,exe - 0 gemfile
rails:runner,r e 0 environment
npm:exec,x,explore Cwp 0 prefix workspace package loglevel
pnpm:exec,dlx CF 0 dir filter package
yarn:exec,dlx p 0 cwd package
bun:x - 0 cwd
mise:exec,x C 0 cd
asdf:exec - 0
rbenv:exec - 0
pyenv:exec - 0
direnv:exec - 1
doppler:run pct 0 project config token
infisical:run - 0 env path projectId token
op:run - 0 env-file account
dotenvx:run f 0 env-file
railway:run se 0 service environment
chamber:exec b 1 backend
aws-vault:exec d 1 duration region
perf:record,stat,trace eFoc 0
nix:develop,shell,run - 0
guix:shell,environment - 0
pipx:run - 0 spec python index-url pip-args
coverage:run m 0 source omit include rcfile data-file concurrency context
foreman:run ef 0 env procfile
honcho:run ef 0 env procfile
fnm:exec - 0 using
nodenv:exec - 0
goenv:exec - 0
jenv:exec - 0
volta:run - 0 node npm pnpm yarn
nvm:exec,run - 0
rustup:run - 1
cargo:watch C 0
lerna:exec - 0 scope ignore since concurrency loglevel
nx:exec - 0 projects
composer:exec d 0 working-dir
ip:exec n 1
consul:lock - 1
sst:shell,bind,dev - 0 stage profile
netlify:dev:exec - 0
vercel:run - 0 environment git-branch token scope cwd
corepack:npm,npx,pnpm,pnpx,yarn - 0
opam:exec - 0 switch
launchctl:submit,asuser lpoe 0
""").items()}
ONE_OFF = _table("npx pw 0 package workspace\nbunx p 0 package\npnpx p 0 package\nuvx " + _UV)      # fetch a package and start the program in it
# What can stand before that subcommand: yarn workspace NAME exec, pnpm recursive exec, ip netns exec.
GROUPS = {"yarn": {"workspace": 2, "workspaces": 2}, "pnpm": {"recursive": 1, "multi": 1, "m": 1}, "hatch": {"env": 1}, "vercel": {"env": 1},
          "ip": {"netns": 1, "vrf": 1}}
# These start a script by its name alone, with this interpreter.
SCRIPTS_OF = {"uv": "python", "pdm": "python", "hatch": "python", "pipx": "python", "coverage": "python", "bundle": "ruby", "rails": "ruby"}
# `docker exec NAME cmd` and `docker run IMAGE cmd`: the options before the name that take no value; all others do.
CONTAINERS = {"docker", "podman", "nerdctl", "docker-compose", "podman-compose"}
NO_VALUE = set("""detach interactive tty rm init privileged read-only publish-all no-healthcheck oom-kill-disable sig-proxy quiet build no-deps no-TTY
no-tty service-ports use-aliases remove-orphans quiet-pull quiet-build replace no-hosts rmi latest help""".split())
# Options of curl and wget that take a value.
CURL_LONG = set("""abstract-unix-socket alt-svc aws-sigv4 cacert capath cert cert-type ciphers config connect-timeout
connect-to continue-at cookie cookie-jar create-file-mode crlfile curves data data-ascii data-binary data-raw
data-urlencode delegation dns-interface dns-ipv4-addr dns-ipv6-addr dns-servers doh-url dump-header egd-file engine
etag-compare etag-save expect100-timeout form form-string ftp-account ftp-alternative-to-user ftp-method ftp-port
happy-eyeballs-timeout-ms haproxy-clientip header hostpubmd5 hostpubsha256 hsts interface ipfs-gateway json
keepalive-cnt keepalive-time key key-type krb libcurl limit-rate local-port login-options mail-auth mail-from mail-rcpt
max-filesize max-redirs max-time netrc-file noproxy oauth2-bearer output output-dir parallel-max pass pinnedpubkey
preproxy proto proto-default proto-redir proxy proxy-cacert proxy-capath proxy-cert proxy-cert-type proxy-ciphers
proxy-crlfile proxy-header proxy-key proxy-key-type proxy-pass proxy-pinnedpubkey proxy-service-name
proxy-tls13-ciphers proxy-tlsauthtype proxy-tlspassword proxy-tlsuser proxy-user proxy1.0 pubkey quote random-file range
rate referer request request-target resolve retry retry-delay retry-max-time sasl-authzid service-name socks4 socks4a
socks5 socks5-gssapi-service socks5-hostname speed-limit speed-time stderr telnet-option tftp-blksize time-cond tls-max
tls13-ciphers tlsauthtype tlspassword tlsuser trace trace-ascii trace-config unix-socket upload-file url url-query user
user-agent variable write-out""".split())
WGET_LONG = set("""backups ciphers compression ftp-password ftp-user hsts-file local-encoding pinnedpubkey prefer-family progress random-file regex-type
rejected-log remote-encoding report-speed retry-on-http-error secure-protocol warc-dedup warc-file warc-header warc-max-size warc-tempdir append-output output-file input-file base config execute tries output-document start-pos timeout
dns-timeout connect-timeout read-timeout wait waitretry quota bind-address limit-rate restrict-file-names user password
use-askpass cut-dirs directory-prefix default-page http-user http-password proxy-user proxy-password referer header
max-redirect user-agent load-cookies save-cookies post-data post-file method body-data body-file certificate
certificate-type private-key private-key-type ca-certificate ca-directory crl-file level accept reject accept-regex
reject-regex domains exclude-domains follow-tags ignore-tags include-directories exclude-directories""".split())
# Most programs take the beginning of a long option for all of it: tar --to-com X, git push --mir. These are the names that matter here, with
# those that one of them begins with but that stand for themselves. shell.whole_options() writes them out.
CUT_SHORT = {prog: names.split() for progs, _, names in (re.sub(r"\s+", " ", row).partition(": ") for row in re.split(r"\n(?=\S)", """
rm: recursive force dir no-preserve-root interactive
chmod chown chgrp: recursive reference from no-preserve-root
cp: recursive archive force link symbolic-link target-directory no-target-directory parents suffix remove-destination
mv: force target-directory no-target-directory suffix
ln: symbolic force target-directory no-target-directory suffix
install: target-directory no-target-directory directory mode owner group suffix
truncate touch: size reference
shred: remove
sort shuf: output compress-program temporary-directory
split: filter suffix-length lines bytes number
tee: append
date: set
grep egrep fgrep: regexp file recursive dereference-recursive include exclude exclude-dir exclude-from count quiet files-with-matches
 files-without-match
sed: expression file in-place
awk gawk: file source exec include load assign
tar bsdtar: to-command use-compress-program rsh-command info-script new-volume-script checkpoint-action checkpoint directory file files-from
 exclude-from exclude extract get create append update delete remove-files list absolute-names to-stdout transform strip-components
 one-top-level concatenate catenate
cpio: directory extract create file rsh-command
make gmake: eval file makefile directory include-dir
patch: directory output input dry-run reject-file strip prefix suffix fuzz
git: force force-with-lease force-if-includes delete mirror prune all branches tags follow-tags hard exec receive-pack upload-pack extcmd
 open-files-in-pager no-verify dry-run template config config-env output output-directory remote global system local file worktree cached
 unset unset-all replace-all add get get-all get-regexp list amend message repo push-option depth deepen jobs shallow-since shallow-exclude
 refmap server-option negotiation-tip strategy strategy-option prefix reason separate-git-dir initial-branch object-format branch origin
 reference reference-if-able filter bundle-uri ref-format recursive recurse-submodules chmod untracked-files exclude-standard others
 bare expire interactive patch cache exclude follow int or recurse ref replace shallow temp untracked
fish: command init-command
gpg: output export-secret-keys export-secret-subkeys decrypt export
gdb: command eval-command init-command init-eval-command
strace: summary
octave: eval
ncat: exec sh-exec lua-exec listen output append-output
less: log-file LOG-FILE
logger: server file socket
su runuser: command session-command shell login user group
script: command
psql: command file output log-file host username dbname set variable
mysql mariadb: execute init-command pager tee host user password defaults-file defaults-extra-file
mysqldump mariadb-dump: result-file host user password all-databases
pg_dump pg_dumpall pg_restore: file host clean create
pip: index-url extra-index-url find-links requirement constraint target prefix root editable trusted-host proxy pre
npm npx pnpm: registry prefix global location script-shell userconfig globalconfig ignore-scripts dry-run package call workspace ca
http.server: directory bind
zip: unzip-command
aws: recursive delete force endpoint-url dryrun acl
gem: source install-dir
xargs: replace null eof max-lines exit
curl: """ + " ".join(sorted(CURL_LONG)) + """ head crlf netrc parallel socks5-gssapi
wget: """ + " ".join(sorted(WGET_LONG)) + """ background recursive mirror""")) for prog in progs.split()}
# …and these the beginning of a subcommand: npm pub, gem pus, php artisan migr:fr.
CUT_VERBS = {"npm": "i install init un unpublish t token run publish config exec", "gem": "install push yank exec",
             "composer": "i global require config",
             "artisan": "migrate:fresh db:wipe tinker test"}
# These show what they are given.
PRINTERS = {"cat", "less", "more", "sort", "uniq", "tee", "head", "tail", "tac", "rev", "nl", "column", "bat", "batcat", "tr", "base64", "xxd", "od",
            "hexdump", "echo", "printf"}
PRIVILEGE = {"sudo": ("ugpCrtTUhDR", {"user", "group", "prompt", "chdir", "role", "type", "host", "close-from", "chroot", "command-timeout",
                                        "other-user"}), "doas": ("uC", ()),
             "pkexec": ("", {"user"}), "su": ("", ()), "runuser": ("", ()), "gosu": ("", ()), "su-exec": ("", ()),
             "run0": ("uDg", {"user", "group", "chdir", "unit", "property", "slice", "setenv"})}
# Options whose value is a whole command line: short letters, long names.
LINE_OPTIONS = {
    "script": ("c", "command"), "sg": ("c", ""), "npm": ("c", "call"), "npx": ("c", "call"), "nix-shell": ("", "run command"),
    "nodemon": ("x", "exec"), "cargo-watch": ("sx", "shell exec"), "hyperfine": ("psc", "prepare setup conclude cleanup"),
    "split": ("", "filter"), "sort": ("", "compress-program"), "man": ("PH", "pager html"), "zip": ("", "unzip-command"),
    "tar": ("IF", "to-command use-compress-program rsh-command info-script new-volume-script checkpoint-action"),
    "doppler": ("", "command"), "infisical": ("", "command"),
    "fzf": ("", "preview"), "bat": ("", "pager"), "delta": ("", "pager"), "cdk": ("a", "app"), "go": ("",
            "exec toolexec vettool -exec -toolexec -vettool"),
    "bsdtar": ("", "use-compress-program"), "wget": ("", "use-askpass"), "rsync": ("e", "rsh"), "scp": ("S", ""), "sftp": ("S", ""), "make": ("E",
            "eval"),
    "ag": ("", "pager"), "ack": ("", "pager"), "mosh": ("", "ssh"), "mysql": ("", "pager"), "mariadb": ("", "pager"), "gem": ("", "editor"),
}
# Programs whose plain words are whole command lines.
TAKE_LINES = {"concurrently", "hyperfine", "npm-run-all", "tmux", "screen", "watch", "entr", "script", "sg"}
VI = {"vim", "vi", "nvim", "gvim", "mvim", "view", "ex", "rvim", "rview", "vimdiff", "ed", "red"}
# Programs that start others from their own language: vim's :!cmd, sqlite's .shell cmd, psql's \! cmd, sed's e cmd.
SHELLS_OUT = VI | {"emacs", "less", "more", "sqlite3", "psql", "mysql", "mariadb", "dc", "gdb",
              "lldb", "ftp", "sftp", "lftp", "expect", "gnuplot"}
# …and those with a command in one of their words in some other way: what stands around it.
AROUND = {name: Pattern(rx, re.S) for names, rx in (
    ("mvn mvnw", r"-Dexec\.executable=(.*)"), ("fastlane", r"command:(.*)"), ("convert magick mogrify identify", r"\|(.*)"),
    ("apt apt-get aptitude", r"(?i)(?:-o)?[\w:-]{0,80}::(?:pre|post)-(?:invoke|install)[\w:-]{0,80}=(.*)"),
    ("latexmk", r"--?(?:pdf|xe|lua|dvilua|pdfxe)?(?:la)?tex=(.*)"), ("hg", r"(?:--config=)?(?:alias|hooks)\.[\w.-]+=!?(.*)"), ("rpm rpmbuild rpmspec", r"(?>.*?%\()(.*)\).*"),
    ("pdflatex xelatex lualatex latex tex", r"(?>.*?write18\s*\{)(.*?)\}.*"), ("m4", r"(?>.*?\be?syscmd\(`?)(.*?)'?\).*"),
    ("fzf", r"(?>.*?\b(?:execute|become|reload|transform)[\w-]{0,30}[(:\[{])(.*?)[)\]}]?"),
    ("psql", r"(?i)(?>.*?\b(?:to|from)\s+program\s+')(.*?)'.*"))
          for name in names.split()}
# Options with code in some language: its name, letters, names.
CODE_OPTIONS = {"rake": ("ruby", "epE", "execute execute-print execute-continue"), "latexmk": ("perl", "e", ""), "exiftool": ("perl", "", "-if -p"),
                "pylint": ("python", "", "init-hook"), "mongosh": ("node", "", "eval"), "mongo": ("node", "", "eval")}
# Consoles of frameworks do what a language, or a database, does with the same code: which one, how it takes code, their own options that hold some,
# and what their plain words are. Without any, they take their input.
CONSOLES = {name: tuple(row) for names, *row in (
    ("manage.py shell|manage.py shell_plus|django-admin shell|django-admin shell_plus|django shell|scrapy shell", "python", "-c", "c", "command", ""),
    ("flask shell|odoo shell|odoo-bin shell", "python", "-c", "", "", ""), ("rails console|rails c", "ruby", "-e", "", "", ""),
    ("irb|pry", "ruby", "-e", "e", "exec", "file"), ("artisan tinker|console psysh|psysh|wp shell|wp eval-file|drush php:script|drush scr", "php", "-r", "", "execute", "file"),
    ("wp eval|drush php:eval|drush php-eval|drush ev", "php", "-r", "", "", "code"), ("mix run", "elixir", "-e", "e", "eval", "file"), ("iex", "elixir", "-e", "e", "eval", ""),
    ("manage.py dbshell|django-admin dbshell|rails dbconsole|rails db", "psql", "-c", "", "", "")) for name in names.split("|")}
# What cmake -E does by other names.
CMAKE = {"remove_directory": "rm -r", "remove": "rm", "copy": "cp", "copy_if_different": "cp", "copy_directory": "cp -r", "rename": "mv",
         "make_directory": "mkdir -p", "create_symlink": "ln -s", "create_hardlink": "ln", "chdir": "env -C", "time": "time", "env": "env"}
LEAD = Pattern(r"(?:\s*(?:exec=|[:+|!\\]+|\.(?:shell|system|output|once|import)\s|platform shell\s|\\e|"
                  r"(?:silent|shell|system|spawn|exec|terminal|r|(?:/[^/]*/|[\d,$]*)e)[\s!]+))+\s*[\"']?")
# Their words are text for people, patterns, or lines for another machine.
TEXT = set("""echo printf grep egrep fgrep rg ag ack jq yq gh glab hub say notify-send logger wall read test [ expr basename dirname figlet
cowsay curl wget http https xh mail mutt sendmail osascript export declare local readonly typeset unset let true false cd dialog zenity
ssh docker podman kubectl oc heroku fly flyctl vagrant gcloud lxc incus multipass limactl railway adb wsl""".split())
# Programs that start nothing named in their words.
KNOWN = TEXT | set("""ls cat head tail less more wc stat file sort uniq cut tr diff cmp comm tree du df find fd fdfind sed sd awk gawk mawk tee touch
mkdir rmdir ln cp mv rm chmod chown chgrp dd shred tar bsdtar gzip gunzip bzip2 xz zstd zip unzip 7z rar unrar git svn hg brew port apt
apt-get aptitude dpkg dnf yum rpm pacman apk snap choco scoop winget nvm sdk rustup corepack npm pnpm yarn bun pip uv poetry pipenv pdm hatch
conda mamba bundle gem composer cargo go mvn gradle gradlew mvnw dotnet swift xcodebuild pod fastlane flutter dart make cmake ninja just task
rake rails python node nodejs perl ruby php lua java javac kotlin kotlinc scala deno tsx ts-node tsc eslint prettier jest vitest mocha
pytest ruff black mypy pylint flake8 tox nox pre-commit next vite webpack turbo nx lerna expo eas ng vue astro gatsby hugo jekyll storybook
playwright cypress psql mysql mariadb sqlite3 mongosh redis-cli duckdb createdb dropdb pg_dump pg_restore prisma supabase vercel netlify
wrangler serverless sst cdk sam aws gsutil bq az doctl terraform tofu pulumi helm kustomize k9s kind minikube k3d argocd flux ansible
ansible-playbook packer vault consul nomad systemctl service journalctl launchctl ps top htop kill pkill killall pgrep lsof netstat ss ip
ifconfig ping dig nslookup host whois traceroute nmap which whereis type hash man tldr info apropos whatis history alias unalias jobs fg bg
wait sleep date cal uptime uname hostname whoami id groups locale env printenv set shopt ulimit umask pwd pushd popd dirs source . eval exit
return code cursor subl vim vi nvim nano emacs open xdg-open pbcopy pbpaste xclip xsel base64 openssl gpg ssh-keygen ssh-add ssh-agent
md5sum shasum sha256sum ffmpeg ffprobe convert magick exiftool pandoc latexmk pdflatex qpdf act trivy grype syft semgrep gitleaks
trufflehog snyk hadolint shellcheck shfmt cloc tokei bat eza exa zoxide fzf delta lazygit tig claude codesign emulator keytool crontab at
batch rsync scp sftp nc ncat netcat socat telnet ftp lftp trap xargs parallel sudo doas su fnm nodenv goenv jenv volta opam luarocks starship
direnv pyenv rbenv mise asdf dircolors keychain register-python-argcomplete ssh-copy-id
virtualenv mkvirtualenv workon rmvirtualenv nodeenv ctest bats newman phpunit kubectx kubens fastboot""".split()) | SHELLS
# An option with a text for people, and words that make one of a line: `fixed (sudo is no longer needed)` is no command.
SAYS = Pattern(r"(?s)(?:-m|--(?:title|subject|summary|body|description|desc|message|msg|text|notes?|reason|comment|prompt|content|caption))(?:=.*)?")
SENTENCE = Pattern(r"(?i)a|an|the|is|are|was|were|be|been|not|no|never|vs|for|of|to|in|on|at|by|with|and|or|but|when|while|after|before|out|as|only|still|again|if|than"
                   r"|que|para|com|de|da|do|em|n\u00e3o|\u00e9|s\u00e3o|uma?|el|la|los|las|en|es|son|por|una?|con|y|e|o")
# Programs whose effect the rules know.
WATCHED = SHELLS | set("""rm rmdir unlink shred srm rimraf trash dd truncate mv cp tee ln install chmod chown chgrp mkfs wipefs curl wget http nc ncat
netcat socat telnet ssh scp sftp rsync ftp sudo su doas pkexec run0 eval source python node perl ruby php osascript pwsh powershell claude
crontab git docker podman kubectl find xargs tar unzip dig nslookup openssl base64 cat env printenv psql mysql sqlite3 redis-cli mongosh npm npx
pip aws gcloud gsutil rclone systemctl launchctl iptables ufw shutdown reboot dropdb diskutil security""".split())
# Programs whose own options end where another program begins, by the letters and names that take a value.
OWN_OPTIONS = {**WRAPPERS, **ONE_OFF, **{name: SPECIAL[name] for name in ("xargs", "parallel")},
               **{name: (PRIVILEGE[name][0], 0, PRIVILEGE[name][1]) for name in ("sudo", "doas", "pkexec", "run0")}}
# Those that are files of their own, and not only words of the shell.
ON_DISK = (KNOWN | WATCHED | set(INTERPRETERS) | set(OWN_OPTIONS)) - set("""cd pushd popd dirs source . eval exec exit return export declare local readonly
typeset unset let set shopt trap history builtin""".split())
# Homebrew installs the GNU tools with a g in front; npm packages do not always carry the name of their program.
OTHER_NAMES = dict({"g" + n: n for n in """rm cp mv ln dd chmod chown chgrp cat head tail tee timeout nice nohup env stdbuf shred truncate unlink
rmdir mkdir touch install sort split sed awk find xargs tar grep base64 make time""".split()},
                   **{"claude-code": "claude", "del-cli": "rimraf", "del": "rimraf", "trash-cli": "trash", "trash-put": "trash",
                      "aws-cli": "aws", "azure-cli": "az", "opentofu": "tofu", "nawk": "awk", "original-awk": "awk"})
# Images that start the program they are named after, besides those of programs that the rules watch: `docker run hashicorp/terraform destroy`.
PROGRAM_IMAGES = {"terraform", "tofu", "helm", "pulumi", "az", "cloudflared", "ngrok"}
LOADER = Pattern(r"ld(?:-linux|-musl|64|-\d)?[\w.-]*\.so(?:\.\d+)*")      # /lib64/ld-linux-x86-64.so.2 PROGRAM starts it
# Folders of tools that the user's own shell names: `$ANDROID_HOME/platform-tools/adb`, `. "$NVM_DIR/nvm.sh"`.
TOOL_HOMES = set("""NVM_DIR PYENV_ROOT RBENV_ROOT SDKMAN_DIR CARGO_HOME VIRTUAL_ENV CONDA_PREFIX ASDF_DIR VOLTA_HOME HOMEBREW_PREFIX EMSDK IDF_PATH
ANDROID_HOME ANDROID_SDK_ROOT ANDROID_NDK_HOME JAVA_HOME FLUTTER_ROOT FLUTTER_HOME GOPATH GOBIN GOROOT PNPM_HOME BUN_INSTALL DENO_INSTALL DOTNET_ROOT
MAVEN_HOME M2_HOME GRADLE_HOME KREW_ROOT NODENV_ROOT GOENV_ROOT FNM_DIR N_PREFIX""".split())
TOOL_HOME = Pattern(r"\$(?:%s)(?:/[\w-][\w.-]*)+" % "|".join(sorted(TOOL_HOMES)))
# Variables whose value some program runs as a command…
RUN_FROM_ENV = set("""GIT_SSH_COMMAND GIT_SSH GIT_EXTERNAL_DIFF GIT_PAGER PAGER MANPAGER SYSTEMD_PAGER BAT_PAGER GIT_EDITOR GIT_SEQUENCE_EDITOR
EDITOR VISUAL GIT_ASKPASS SSH_ASKPASS SUDO_ASKPASS LESSOPEN LESSCLOSE PROMPT_COMMAND BROWSER GIT_PROXY_COMMAND RSYNC_RSH CVS_RSH
FZF_DEFAULT_COMMAND FZF_CTRL_T_COMMAND FZF_ALT_C_COMMAND npm_config_script_shell npm_config_git NPM_CONFIG_SCRIPT_SHELL NPM_CONFIG_GIT AWS_PAGER GH_PAGER
GH_EDITOR GH_BROWSER GLAB_PAGER KUBE_EDITOR KUBECTL_EXTERNAL_DIFF PSQL_PAGER PSQL_EDITOR SYSTEMD_EDITOR SUDO_EDITOR DELTA_PAGER SVN_SSH SVN_EDITOR
HGEDITOR HGMERGE RSYNC_CONNECT_PROG RESTIC_PASSWORD_COMMAND BORG_PASSCOMMAND BORG_RSH FCEDIT RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER""".split())
# …or as options of its own, some of which start programs. How it reads them: as words, or as one text.
OPTIONS_FROM_ENV = {"TAR_OPTIONS": "tar %s", "MANOPT": "man %s x", "ZIPOPT": "zip %s", "LESS": "less '%s' x", "VIMINIT": "vim -c '%s'", "EXINIT": "ex -c '%s'",
                    "GVIMINIT": "vim -c '%s'", "FZF_DEFAULT_OPTS": "fzf %s", "MAKEFLAGS": "make %s", "GNUMAKEFLAGS": "make %s", "ACK_OPTIONS": "ack %s x"}
# …or loads as code: a script, and a library nobody can read.
SCRIPT_FROM_ENV = {"BASH_ENV": "sh", "ENV": "sh", "PYTHONSTARTUP": "python"}
LIBRARY_FROM_ENV = {"LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "GCONV_PATH", "PERL5DB", "GIT_EXEC_PATH", "GIT_TEMPLATE_DIR"}


def program(word):
    """The program a word would start: without folder, version, .exe, Homebrew's g, or zsh's =."""
    name = os.path.basename(word.rstrip("/"))
    if name.endswith(".exe"):
        name = name[:-4]
    if len(name) > 1 and name[0] == "=":
        name = name[1:]
    name = name[:name.index("@", 1)] if "@" in name[1:] else name       # npx rimraf@5
    return OTHER_NAMES.get(name, name)


def started_by(word):
    """The program that starts when this is the first word of a command. The disk of a Mac does not mind capitals: RM is rm there. The shell does."""
    name = program(word)
    small = name.lower()
    m = VERSIONED.fullmatch(small)
    return program(small) if name != small and name not in KNOWN and (m.group(1) if m else small) in ON_DISK else name


def watched(word):
    name = program(word)
    m = VERSIONED.fullmatch(name)
    return (m.group(1) if m else name) in WATCHED


def says(text):
    """Is this a sentence for people? Letters only, no path, option or sign of the shell, and one of the small words every sentence needs."""
    words = [w.strip("()'\".,:!?") for w in text.split()]
    return len(words) > 2 and all(re.fullmatch(r"[^\W_](?:[\w'\u2019-]*\w)?", w) for w in words if w) and any(SENTENCE.fullmatch(w) for w in words[1:])


def holds_command(text):
    """Does a command in this text start a program the rules watch?"""
    for piece in re.split(r"[;&|\n(){}`]+", text):
        words = piece.split()
        while words and re.match(r"[A-Za-z_]\w*=", words[0]):
            words.pop(0)
        if words and watched(words[0].strip("\"'\\")):
            return True
    return False


def held(word):
    """A word, and what may be the value in it when it is an option: -e'1e x', -ne'1e x', --expression='1e x', +'!x'."""
    return [word] if word[:1] not in ("-", "+") else [word, word.partition("=")[2], word[1:], word[2:], word[3:], word[4:]]


def escapes(text):
    """The commands inside the languages of SHELLS_OUT: `:!rm x` holds `rm x`."""
    for line in re.split(r"[\n;]", text):
        for piece in [line] + line.split("|")[1:]:
            m = LEAD.match(piece)
            if m and m.end() and holds_command(piece[m.end():]):
                yield piece[m.end():].rstrip("\"' ") if m.group(0).endswith(("'", '"')) else piece[m.end():]
