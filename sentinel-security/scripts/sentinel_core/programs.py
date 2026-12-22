"""Programs that start other programs, and where in their words the other one is.

Without this, `script -c 'rm -rf ~'` would look like a harmless `script`. No such
list is ever complete. So for a program that is in none of the tables, the reader
looks for a program the rules watch among its words, and judges that one too.
"""
from __future__ import annotations

import os
import re

from .common import Pattern


def _table(text):
    """name | short options that take a value | plain words before the program | long options that take a value.
    A line that starts with a space goes on with the one before it."""
    out = {}
    for line in re.split(r"\n(?=\S)", text.strip()):
        name, short, skip, *long = line.split()
        out[name] = ("" if short == "-" else short, int(skip), set(long))
    return out


SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "rbash", "yash", "csh", "tcsh"}
VERSIONED = Pattern(r"(python|pip|pypy|node|ruby|perl|php|lua|gcc|clang|java)[\d.]+")
# What runs code: the options that hold it, by letter and by name; other letters that take a value; subcommands before the script.
_PYTHON, _NODE, _TSX = ("c", "", "WXm", ()), ("ep", "eval print", "rC", ("run", "watch")), ("ep", "eval print", "r", ("watch",))
PYTHONS = {"python", "pypy", "ipython", "py"}
INTERPRETERS = dict.fromkeys(SHELLS, ("", "", "oO", ())) | {
    "source": ("", "", "", ()), ".": ("", "", "", ()), "fish": ("cC", "command init-command", "dfo", ()),
    **dict.fromkeys(PYTHONS, _PYTHON), "node": _NODE, "nodejs": _NODE, "nodemon": ("", "", "wexidC", ()),
    "tsx": _TSX, "vite-node": _TSX, "jiti": _TSX, "esno": _TSX, "ts-node-esm": _TSX, "swc-node": _TSX, "ts-node": ("ep", "eval print", "rPO", ()),
    "bun": ("ep", "eval print", "r", ("run", "x")), "deno": ("", "", "c", ("run", "serve", "test", "bench", "compile", "install")),
    "perl": ("eE", "", "IMmF", ()), "ruby": ("e", "", "IrC", ()), "php": ("rBRE", "run", "dcSt", ()), "lua": ("e", "", "l", ()),
    "osascript": ("e", "", "l", ()), "Rscript": ("e", "", "", ()), "elixir": ("e", "eval", "r", ()), "groovy": ("e", "", "", ()),
    "scala": ("e", "", "", ()), "streamlit": ("", "", "", ("run",))}
LONG_VALUES = {"require", "import", "loader", "experimental-loader", "env-file", "conditions", "input-type", "config", "project", "tsconfig",
               "check-hash-based-pycs", "title", "rcfile", "init-file", "emulate", "ext", "exec", "ignore", "delay"}
# Options that name a file to run before the script.
PRELOADS = dict.fromkeys(("node", "nodejs", "bun", "tsx", "ts-node"), ("r", "require import loader experimental-loader preload"))
PRELOADS.update(ruby=("r", ""), bash=("", "rcfile init-file"))
# With these an interpreter only checks how the script is written.
ONLY_CHECKS = {"node": "-c|--check", "nodejs": "-c|--check", "ruby": "-c", "php": "-l|--syntax-check"}
# Modules that `python -m` starts to run the script named after them.
RUNS_SCRIPT = {"cProfile", "profile", "pdb", "trace", "runpy", "coverage", "debugpy", "IPython", "kernprof", "line_profiler", "memory_profiler",
               "viztracer", "scalene", "pyinstrument"}
WRAPPERS = _table("""
env uCS 0 unset chdir split-string
cross-env - 0
cross-env-shell - 0
nohup - 0
nice n 0 adjustment
ionice cnpPu 0 class classdata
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
watch nq 0 interval equexit
chronic - 0
caffeinate tw 0
unbuffer - 0
chroot - 1 userspec groups
strace abeIopsSuEPUOX 0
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
chrt TPD 1
setpriv - 0 reuid regid groups inh-caps ambient-caps bounding-set securebits selinux-label apparmor-profile
prlimit p 0
runcon turl 0 type user role range
systemd-run puHMtEd 0 unit property slice uid gid setenv description working-directory on-active on-boot on-calendar
systemd-inhibit - 0 what who why mode
unshare SGRw 0 root wd setuid setgid map-user map-group
nsenter tSGr 0 target setuid setgid
proot rbwqk 0
dbus-run-session - 0 config-file
xvfb-run efnps 0 server-num server-args error-file
proxychains f 0
proxychains4 f 0
torsocks aPu 0
torify - 0
valgrind - 0
rlwrap aCDfHlmMopPqsStzw 0
sem jS 0 jobs semaphorename
cpulimit lpeP 0 limit pid exe path
faketime f 1
chpst uUbmdofcrte/ 0
daemonize aceolpu 0
sandbox-exec fpnD 0
xcrun - 0 sdk toolchain
entr - 0
envdir - 1
setuidgid - 1
tini pegs 0
dumb-init r 0
ssh-agent aEOPt 0
""")
SETS_ENV = {"env", "cross-env", "cross-env-shell"}             # NAME=value words before the program are its environment
KEEP = {"chroot", "nsenter", "systemd-run"}                    # the wrapper itself matters to the rules too
STARTS_IN = "chdir cwd cd dir directory wd workdir working-directory"          # options with the folder in which the program starts
STARTS_IN_C = {"env", "git", "mise", "npm", "pnpm", "poetry"}                  # with these also -C
# The same columns for two programs that start others in ways of their own.
SPECIAL = _table("""
git Cc 0 git-dir work-tree namespace
parallel jSIaNnLlPC 0 jobs arg-file colsep delay joblog results timeout retries tmpdir wd workdir
""")
_UV = """pwfiPC 0 with with-editable with-requirements python extra no-extra group no-group only-group env-file project directory package index
 default-index index-url extra-index-url find-links config-file cache-dir color exclude-newer resolution prerelease python-preference from"""
# The program follows one of these subcommands: name:subcommands, then the same columns as above.
RUNNERS = {name.partition(":")[0]: (name.partition(":")[2].split(","),) + row for name, row in _table("""
poetry:run CP 0 directory project
pipenv:run - 0
uv:run """ + _UV + """
hatch:run epc 0 env project config
pdm:run p 0 project
rye:run p 0 pyproject
pixi:run e 0 environment manifest-path
conda:run np 0 name prefix cwd
mamba:run np 0 name prefix cwd
micromamba:run np 0 name prefix cwd
bundle:exec - 0 gemfile
rails:runner,r e 0 environment
npm:exec,x Cwp 0 prefix workspace package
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
opam:exec - 0 switch
launchctl:submit,asuser lpoe 0
""").items()}
ONE_OFF = _table("npx pw 0 package workspace\nbunx p 0 package\npnpx p 0 package\nuvx " + _UV)      # fetch a package and start the program in it
# These start a script by its name alone, with this interpreter.
SCRIPTS_OF = {"uv": "python", "pipx": "python", "coverage": "python", "bundle": "ruby", "rails": "ruby"}
# `docker exec NAME cmd` and `docker run IMAGE cmd`: the options before the name that take no value; all others do.
CONTAINERS = {"docker", "podman", "nerdctl", "docker-compose", "podman-compose"}
NO_VALUE = set("""detach interactive tty rm init privileged read-only publish-all no-healthcheck oom-kill-disable sig-proxy quiet build no-deps no-TTY
no-tty service-ports use-aliases remove-orphans quiet-pull quiet-build replace no-hosts rmi latest help""".split())
PRIVILEGE = {"sudo": ("ugpCrtTUhDR", {"user", "group", "prompt", "chdir", "role", "type", "host", "close-from"}), "doas": ("uC", ()),
             "pkexec": ("", {"user"}), "su": ("", ()), "runuser": ("", ()), "gosu": ("", ()), "su-exec": ("", ()),
             "run0": ("uDg", {"user", "group", "chdir", "unit", "property", "slice", "setenv"})}
# Options whose value is a whole command line: short letters, long names.
LINE_OPTIONS = {
    "script": ("c", "command"), "sg": ("c", ""), "npm": ("c", "call"), "npx": ("c", "call"), "nix-shell": ("", "run command"),
    "nodemon": ("x", "exec"), "cargo-watch": ("sx", "shell exec"), "hyperfine": ("psc", "prepare setup conclude cleanup"),
    "split": ("", "filter"), "sort": ("", "compress-program"), "man": ("PH", "pager html"), "zip": ("", "unzip-command"),
    "tar": ("IF", "to-command use-compress-program rsh-command info-script new-volume-script checkpoint-action"),
    "doppler": ("", "command"), "infisical": ("", "command"),
    "bsdtar": ("", "use-compress-program"), "rsync": ("e", "rsh"), "scp": ("S", ""), "sftp": ("S", ""), "make": ("", "eval"),
}
# Programs whose plain words are whole command lines.
TAKE_LINES = {"concurrently", "hyperfine", "npm-run-all", "tmux", "screen", "watch", "entr", "script", "sg"}
# Programs that start others from their own language: vim's :!cmd, sqlite's .shell cmd, psql's \! cmd, sed's e cmd.
SHELLS_OUT = {"vim", "vi", "nvim", "ex", "view", "ed", "emacs", "less", "more", "sqlite3", "psql", "mysql", "mariadb", "dc", "sed", "gdb",
              "lldb", "ftp", "sftp", "lftp", "expect", "R", "octave", "gnuplot"}
LEAD = Pattern(r"(?:\s*(?:exec=|[:+|!\\]+|\.(?:shell|system|output|once|import)\s|platform shell\s|\\e|"
                  r"(?:silent|shell|system|spawn|exec|terminal|r|(?:/[^/]*/|[\d,$]*)e)[\s!]+))+\s*[\"']?")
# Their words are text for people, patterns, or lines for another machine.
TEXT = set("""echo printf grep egrep fgrep rg ag ack jq yq gh glab hub say notify-send logger wall read test [ expr basename dirname figlet
cowsay curl wget http https xh mail mutt sendmail osascript export declare local readonly typeset unset let true false cd dialog zenity
ssh docker podman kubectl oc heroku fly flyctl vagrant gcloud lxc incus multipass limactl railway adb wsl""".split())
# Programs that start nothing named in their words.
KNOWN = TEXT | set("""ls cat head tail less more wc stat file sort uniq cut tr diff cmp comm tree du df find fd fdfind sed awk gawk mawk tee touch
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
direnv pyenv rbenv mise asdf dircolors keychain register-python-argcomplete ssh-copy-id""".split()) | SHELLS
# Programs whose effect the rules know.
WATCHED = SHELLS | set("""rm rmdir unlink shred srm rimraf trash dd truncate mv cp tee ln install chmod chown chgrp mkfs wipefs curl wget http nc ncat
netcat socat telnet ssh scp sftp rsync ftp sudo su doas pkexec run0 eval source python node perl ruby php osascript pwsh powershell claude
crontab git docker podman kubectl find xargs tar unzip dig nslookup openssl base64 cat env printenv psql mysql sqlite3 redis-cli mongosh npm npx
pip aws gcloud gsutil rclone systemctl launchctl iptables ufw shutdown reboot dropdb diskutil security""".split())
# Homebrew installs the GNU tools with a g in front; npm packages do not always carry the name of their program.
OTHER_NAMES = dict({"g" + n: n for n in """rm cp mv ln dd chmod chown chgrp cat head tail tee timeout nice nohup env stdbuf shred truncate unlink
rmdir mkdir touch install sort split sed awk find xargs tar grep base64 make time""".split()},
                   **{"claude-code": "claude", "del-cli": "rimraf", "del": "rimraf", "trash-cli": "trash", "trash-put": "trash",
                      "aws-cli": "aws", "azure-cli": "az", "opentofu": "tofu"})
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
FZF_DEFAULT_COMMAND npm_config_script_shell npm_config_git""".split())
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


def watched(word):
    name = program(word)
    m = VERSIONED.fullmatch(name)
    return (m.group(1) if m else name) in WATCHED


def holds_command(text):
    """Does a command in this text start a program the rules watch?"""
    for piece in re.split(r"[;&|\n(){}`]+", text):
        words = piece.split()
        while words and re.match(r"[A-Za-z_]\w*=", words[0]):
            words.pop(0)
        if words and watched(words[0].strip("\"'\\")):
            return True
    return False


def escapes(text):
    """The commands inside the languages of SHELLS_OUT: `:!rm x` holds `rm x`."""
    for line in re.split(r"[\n;]", text):
        for piece in [line] + line.split("|")[1:]:
            m = LEAD.match(piece)
            if m and m.end() and holds_command(piece[m.end():]):
                yield piece[m.end():].rstrip("\"' ") if m.group(0).endswith(("'", '"')) else piece[m.end():]
