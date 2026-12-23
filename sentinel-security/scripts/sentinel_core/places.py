"""What a path or a host is: a credential, the guard itself, a place known for
receiving stolen data, a platform shared by strangers. Plain data and the few
functions that read it."""
from __future__ import annotations

import errno
import fnmatch
import ipaddress
import os
import re
import stat
import time
import unicodedata
from functools import lru_cache

from .common import UNSAFE, Pattern, is_within, read_bytes

# --------------------------------------------------------------------------
# Paths
# --------------------------------------------------------------------------
# Credential stores: no agent task needs to read them. Matched anywhere in the
# path, so another user's home is covered too.
STORES = Pattern(
    r"(?:^|/)(?:"
    r"\.ssh(?:/(?!known_hosts|authorized_keys2?$|config(?:\.d(?:/[^/]*)?)?$|[^/]*\.(?:pub|conf|config)$).*)?$"
    r"|\.aws/(?:credentials|sso(?:/|$)|cli/cache)|\.azure(?:/|$)|\.config/gcloud(?:/|$)|\.kube/(?:config|cache)"
    r"|\.docker/config\.json|\.config/containers/auth\.json|\.config/gh/hosts\.yml|\.config/glab-cli/config\.yml|\.config/hub$|\.config/op(?:/|$)"
    r"|\.config/git/credentials|\.netrc$|_netrc$|\.git-credentials$|\.pypirc$|\.pgpass$|\.my\.cnf$|\.mylogin\.cnf$|\.vault-token$|\.gnupg(?:/|$)"
    r"|\.password-store(?:/|$)|\.terraform\.d/credentials|\.cargo/credentials|\.gem/credentials|\.s3cfg$|\.boto$|\.oci/(?!.*\.pub$).*|\.databrickscfg$"
    r"|\.snowflake/(?:config|connections)\.toml$|\.pulumi/credentials\.json|(?:\.config/|\.)composer/auth\.json|\.config/rclone(?:/|$)|\.rclone\.conf$"
    r"|\.kaggle/kaggle\.json|\.(?:cache/)?huggingface/(?:token|stored_tokens)|\.config/stripe/config\.toml|\.config/doctl/config\.yaml"
    r"|\.(?:config/\.)?wrangler/config/.*\.toml$|(?:\.config|preferences|\.local/share|application support)/(?:netlify/config\.json|com\.vercel\.cli/auth\.json)"
    r"|\.config/configstore/firebase-tools\.json|\.fly/config\.yml|\.railway/config\.json|\.supabase/access-token|\.config/solana/.*\.json$"
    r"|(?:\.config/ngrok|application support/ngrok|\.ngrok2)/ngrok\.yml|\.config/(?:sops/)?age/.*keys?\.txt$|\.local/share/(?:keyrings|kwalletd)(?:/|$)"
    r"|\.config/(?:1password|bitwarden[^/]*)(?:/|$)|\.electrum/wallets(?:/|$)|\.bitcoin/(?:.*/)?wallet[^/]*$|\.ethereum/keystore(?:/|$)|application support/exodus(?:/|$)"
    r"|\.claude/\.credentials\.json|\.codex/auth\.json|\.gemini/oauth_creds\.json|\.local/share/opencode/auth\.json"
    r"|library/keychains(?:/|$)"
    # a whole browser profile, passwords and sessions included
    r"|(?:\.config|application support|appdata/(?:local|roaming)|(?:home/[^/]*|root)/snap)/(?:(?:google[/-])?chrome|chromium|bravesoftware"
    r"|brave-browser|microsoft[/ -]edge|vivaldi|opera|com\.operasoftware\.\w*|arc(?=/|$)|(?:mozilla/)?firefox|thunderbird|librewolf)(?:[ -][^/.]*)?"
    r"(?:/(?:brave-browser[^/]*|opera [^/]*|user data|default|profile [^/]*|common|current))*(?:/profiles(?:/[^/]*)?)?/?$"
    r"|\.var/app/(?:com\.(?:google\.chrome|brave|microsoft\.edge|vivaldi|opera)|org\.(?:mozilla|chromium))[^/]*(?:/config|/data)?/?$"
    r"|\.(?:mozilla(?:/firefox)?|thunderbird|librewolf|waterfox|floorp|zen)(?:/[^/]*\.default[^/]*)?/?$|users/[^/]*/library/(?:cookies|safari)/?$"
    r")"
    r"|^(?:/private)?(?:/etc/(?:shadow|gshadow|sudoers|master\.passwd)|/(?:var/)?run/secrets(?:/|$)|/var/db/dslocal(?:/|$))"         # /etc on macOS
    r"|^/proc/[^/]+(?:/task/[^/]+)?/environ$|^/dev/(?:mem|kmem)$", re.I)
# The files a browser, or a program built like one, keeps logins in. They count only below the folders that such programs use on Linux, macOS and
# Windows: src/chrome/cookies and tests/firefox/key4.db are files of a project.
LOGINS = Pattern(r"(?:login data.*|(?:extension )?cookies(?:\.sqlite)?|.*\.binarycookies|web data|local state|logins(?:-backup)?\.json|key[34]\.db"
                    r"|signons\.sqlite)(?:-journal|-wal)?", re.I)
PROFILES = Pattern(r"(?:^|/)(?:\.config|\.var/app|snap/[^/]*/(?:common|current|\d+)"
                      r"|library/(?:application support|containers|cookies|httpstorages)|appdata/(?:local|roaming)|\.(?:mozilla|thunderbird|librewolf|waterfox|floorp|zen))/", re.I)
# Files with a fixed place that may hold secrets among other things.
MAY_HOLD = Pattern(r"(?:^|/)(?:\.aws/config|\.[a-z_]*_?history|\.local/share/fish/fish_history|\.m2/settings(?:-security)?\.xml|\.gradle/gradle\.properties"
                      r"|\.config/pip/pip\.conf|\.pip/pip\.conf|\.bundle/config|\.nuget/nuget\.config|\.dbt/profiles\.yml|\.terraformrc)$", re.I)
# Files that usually hold a project's secrets: reading one is a decision for a person.
SECRET_NAMES = [".env", ".env.*", "*.env", ".envrc", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "*.kdbx",
                "*.ppk", "id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*", ".htpasswd", "credentials.json",
                "client_secret*.json", "service-account*.json", "service_account*.json", "secrets.y*ml", "secrets.json",
                "secrets.toml", "*.tfstate", "*.tfstate.backup", "master.key", ".npmrc", ".dockercfg"]
NOT_SECRET = ["*.example", "*.sample", "*.template", "*.dist", "*.defaults", "*.pub", "*.example.*", "*.sample.*",
              "*.template.*", "fullchain*.pem", "chain*.pem", "ca.pem", "ca-cert*.pem", "cacert*.pem", "*ca-bundle*.pem", "global-bundle.pem",
              "example.env", "sample.env", ".env.test", "process.env", "import.meta.env", "vim.env"]          # the last three are code
_SECRET_NAME, _HARMLESS_NAME = (Pattern("|".join(map(fnmatch.translate, names))) for names in (SECRET_NAMES, NOT_SECRET))
# The lines of an .npmrc that hold a login. Most of these files only set options and belong in the repository; ${NPM_TOKEN} is a name, not a secret.
NPM_LOGIN = Pattern(r"(?im)^[^=\n]*(?:_auth|_authtoken|_password|\bkey)[ \t]*=[ \t]*[\"']?(?!\$\{)[^\s\"']|://[^/\s:@]*:(?!\$\{)[^/\s@]+@")
STORE_SAMPLES = [".ssh/id_rsa", ".ssh/id_ed25519", ".aws/credentials", ".netrc", ".git-credentials", ".pgpass", ".pypirc",
                 ".kube/config", ".docker/config.json", ".config/gh/hosts.yml", ".gnupg/secring.gpg", ".config/gcloud/credentials.db",
                 ".azure/msal_token_cache.json", ".local/share/keyrings/login.keyring", "Library/Keychains/login.keychain-db",
                 ".config/google-chrome/Default/Login Data", ".config/google-chrome/Default/Cookies", ".mozilla/firefox/ab.default/logins.json",
                 ".mozilla/firefox/ab.default/key4.db", "Library/Application Support/Google/Chrome/Default/Login Data"]
SECRET_SAMPLES = [".env", ".env.local", ".env.production", "id_rsa", "id_ed25519", "server.key", "cert.pem",
                  "credentials.json", ".netrc", ".git-credentials", ".npmrc"]
# So many files have these endings that the ending alone says nothing about secrets.
COMMON = Pattern(r"[*?]+\.(?:json5?|jsonl|ya?ml|toml|txt|xml|ini|conf|cfg|properties|js|ts|py|sh|md|csv|log)", re.I)
# Folders with other people's code, or with results. Nobody keeps a secret there.
SKIP = {".git", ".hg", ".svn", ".sentinel", "node_modules", "bower_components", "vendor", "dist", "build", "out", "target", "coverage", "venv", ".venv",
        "env", "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".next", ".nuxt", ".cache", ".gradle", ".idea", "pods"}
# Files the agent obeys in later sessions.
INSTRUCTIONS = Pattern(r"(?:^|/)(?:CLAUDE(?:\.local)?\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules"
                          r"|\.github/copilot-instructions\.md|\.cursor/rules/.*"
                          r"|\.claude/(?:skills|agents|commands|rules|output-styles)/.*|\.claude/.*/memory/.*"
                          r"|MEMORY\.md)$", re.I)
# Files that decide what the agent may do, or which code runs around it.
SETTINGS = Pattern(r"(?:^|/)(?:\.claude/settings(?:\.local)?\.json|\.claude\.json|\.claude/(?:hooks|plugins)/.*"
                      r"|\.mcp\.json|managed-settings(?:\.d/.*|\.json)|\.git/config|\.gitconfig|\.config/git/config)$",
                      re.I)
# Files that run by themselves later.
STARTUP = Pattern(r"(?:^|/)(?:\.(?:bash|zsh|ksh)?rc|\.(?:bash_|z)?profile|\.bash_login|\.zshenv|\.zlogin"
                     r"|\.config/fish/.*|\.ssh/(?:authorized_keys2?|rc|config(?:\.d/.*)?|[^/]*\.conf(?:ig)?)|\.config/(?:autostart|systemd)/.*"
                     r"|Library/Launch(?:Agents|Daemons)/.*|\.git/hooks/.*|\.husky/.*|sitecustomize\.py|[^/]*\.pth)$"
                     r"|^(?:/private)?(?:/etc/(?:cron|profile|rc|init|systemd|ld\.so|pam|sudoers|bash|zsh|environment|hosts|periodic|paths)"
                     r"|/var/(?:spool/cron|at)/)", re.I)
CRITICAL_DIRS = {"/", "/home", "/Users", "/root", "/etc", "/usr", "/var", "/bin", "/sbin", "/lib", "/lib64", "/opt",
                 "/boot", "/dev", "/proc", "/sys", "/srv", "/mnt", "/media", "/System", "/Library", "/Applications",
                 "/private", "/private/etc", "/private/var", "/Volumes", "/usr/local", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/share", "/var/lib"}
TEMP_DIRS = ["/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp", "/var/folders", "/private/var/folders", "/dev/shm"]


MADE = {}               # name -> [(place, moved), …]: the links that the call being judged makes itself, and what it moves or copies together
                        # with the links in it. None of this is on the disk yet. `place`: what the link says, or the name that the disk still has.
LOST = []               # not empty once there are more links than this follows
MOST_LINKS = 500


def both_forms(path):
    """A path as written and as the disk resolves it now, links included. No system opens one of more than 4,096 characters."""
    plain = os.path.normpath(path)[:4096]
    try:
        real = resolved(plain)
    except (OSError, ValueError):
        real = plain
    return [plain] if real == plain else [plain, real]


def ends(path):
    """Every place that a path may lead to while the call being judged runs, the newest last."""
    plain = os.path.normpath(path)[:4096]
    return follow(plain) or [plain] if MADE else both_forms(path)[-1:]


def forms(path):
    """The path as written, and these places."""
    return list(dict.fromkeys([os.path.normpath(path)[:4096]] + ends(path)))


ASKING = ("/proc/self", "/proc/thread-self")             # they lead to the process that asks, and here that is SENTINEL


def follow(path):
    """The places that a path may lead to: name by name, as a system does it, over the links on the disk and those in MADE."""
    found, known, todo = {}, set(), [([("", ("",))], path.split("/"), {})]
    # `trail`: the folders that we came through, and their names on the disk. `within`: the links whose text we are still following, with the
    # number of names that come after it. One that leads through itself leads nowhere.
    for trail, parts, within in todo:                  # this list grows while it is read
        for k, part in enumerate(parts):
            if part == ".." and len(trail) > 1:
                trail.pop()
            if part in ("", ".", ".."):
                continue
            name, made, links, there = trail[-1][0] + "/" + part, MADE.get(trail[-1][0] + "/" + part, ()), [], []
            for old in [folder + "/" + part for folder in trail[-1][1]] + [place for place, moved in made if moved]:
                try:
                    if stat.S_ISLNK(os.lstat(old).st_mode) and old not in ASKING:
                        links.append(os.readlink(old))
                    else:
                        there.append(old)
                except (OSError, ValueError):
                    pass                               # nor is there anything below it
            after = len(parts) - k - 1
            for text in links + [place for place, moved in made if not moved] if after < within.get(name, 1 << 20) else ():
                folder, names = trail[:1] if text.startswith("/") else trail[:], text.split("/") + parts[k + 1:]
                if (folder[-1][0], *names) not in known:
                    known.add((folder[-1][0], *names))
                    todo.append((folder, names, {**{n: rest for n, rest in within.items() if rest <= after}, name: after}))
            if links and not made and not there:
                break                                  # it is a link, and stays one
            trail.append((name, there))
        else:
            found[trail[-1][0] or "/"] = None
        if len(todo) > (20 if LOST else MOST_LINKS):
            LOST.append(path)
            break
    return list(found)


def straight(path):
    """A path without its `..`, as a system reads them: behind a link, `..` is the folder above the place that the link leads to."""
    cut = (path + "/").rindex("/../") + 4
    usual = follow(os.path.normpath(path[:cut]))
    other = [p for p in follow(path[:cut]) if p not in usual]
    return os.path.normpath(os.path.join(other[-1], path[cut:]) if other else path)


def made(name, place, moved=False):
    """From here on, this name is a link to that place, or what the disk has under that other name is here as well."""
    for n in entries(name) if not LOST else ():
        if n != place and (place, moved) not in MADE.get(n, ()):
            if sum(map(len, MADE.values())) >= MOST_LINKS:
                LOST.append(name)
            else:
                MADE.setdefault(n, []).append((place, moved))


def brings(old, new):
    """What is at `old` is at `new` as well from here on, together with the links in it."""
    for o in [e.rstrip("/") for e in entries(old)] if not LOST else ():
        links = [(new, o, True)] if os.path.islink(o) or os.path.isdir(o) else []
        for name, ways in MADE.items():
            links += [(new + name[len(o):], place, moved) for place, moved in ways if is_within(name, o)]
            links += [(new, place + o[len(name):], True) for place, moved in ways if moved and o != name and is_within(o, name)]
        for link in links:
            made(*link)


def resolved(path):
    """os.path.realpath, without asking the disk about what is below a name that is not there. On a Mac, each question about something
    in /home goes to another program, and a few thousand of them take seconds."""
    here, parts = "/", path.split("/")
    if path[:1] != "/" or ".." in parts:
        return os.path.realpath(path)
    for k, name in enumerate(parts):
        if name in ("", "."):
            continue
        there = os.path.join(here, name)
        try:
            link = stat.S_ISLNK(os.lstat(there).st_mode) and there not in ASKING
        except OSError:
            return os.path.join(here, *(n for n in parts[k:] if n not in ("", ".")))
        if link:
            try:
                os.stat(there)
            except OSError as exc:
                if exc.errno == errno.ELOOP:                    # links in a circle: nobody can open this
                    return os.path.realpath(path)
        here = os.path.realpath(there) if link else there
    return here


def entries(path):
    """The name itself, once the links among its folders are followed: every one that it may be. This is what `rm LINK` takes away, not what
    the link leads to."""
    return [os.path.join(folder, os.path.basename(path)) for folder in ends(os.path.dirname(path))]


def is_link(path):
    return any(os.path.islink(n) or any(not moved or os.path.islink(place) for place, moved in MADE.get(n, ())) for n in entries(path))


def config_dir(home=None):
    """The folder with a person's own Claude Code settings."""
    return os.path.abspath(os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(home or os.path.expanduser("~"), ".claude"))


def names(path):
    """Every name the patterns above may know a file by: as written, as it resolves, and as .claude/… when it is one of the
    person's own Claude Code files under another name. People move that folder, or link its files to a folder of dotfiles."""
    all_of_them, config = forms(path), config_dir()
    for known in (config, os.path.join(config, "settings.json")):
        root = both_forms(known)[-1]
        for real in all_of_them:
            if is_within(real, root):
                return all_of_them + ["/.claude" + known[len(config):] + real[len(root):]]
    return all_of_them


def is_settings(path):
    """Does this file decide what the agent may do, or which code runs around it?"""
    return any(SETTINGS.search(x) for x in names(path))


def stray(path, roots):
    """The place outside of these folders that this path leads to or stands at itself; None when all is inside. `roots` holds both spellings
    of each folder."""
    real = ends(path)
    return None if all(x in roots for x in real) else next((x for x in real + entries(path) if not any(is_within(x, r) for r in roots)), None)


def lies(path, roots):
    """Is this path inside these folders, and the place it leads to as well?"""
    return stray(path, roots) is None


@lru_cache(maxsize=4096)
def folded(path):
    """A path as macOS and Windows compare it: .Sentinel, .SENTINEL and .\u017fentinel are all .sentinel there."""
    return unicodedata.normalize("NFKC", UNSAFE.sub("", path)).casefold()


def same_place(path, folders):
    """is_within for SENTINEL's own files, where a path must not slip through in another spelling. The borders of a
    project are compared letter by letter: there, taking two folders for one would open the second."""
    return any(is_within(folded(p), folded(f)) for p in forms(path) for f in folders)


def is_store(path):
    """Does this path hold logins: a credential store, or what a browser keeps?"""
    path = path[:4096]
    return bool(STORES.search(path) or LOGINS.fullmatch(os.path.basename(path)) and PROFILES.search(path))


def secret_kind(path, policy):
    """'store', 'file' or None: of a link, the worse of its own name and the place it leads to."""
    return max((kind_of(p, policy) for p in names(path)), key=(None, "file", "store").index)


def kind_of(p, policy):
    """The same for one spelling of the path."""
    name = os.path.basename(p)
    rel = os.path.relpath(p, policy.project) if (policy.paths_secret or policy.paths_not_secret) and is_within(p, policy.project) else p
    if any(fnmatch.fnmatch(name, g) or fnmatch.fnmatch(rel, g) for g in policy.paths_not_secret):
        return None
    if is_store(p):
        return "store"
    low = name.lower()
    if any(fnmatch.fnmatch(name, g) or fnmatch.fnmatch(rel, g) for g in policy.paths_secret):
        return "file"
    if _SECRET_NAME.match(low) and not _HARMLESS_NAME.match(low) and not (low == ".npmrc" and only_options(p)):
        return "file"
    return "file" if MAY_HOLD.search(p) else None


def only_options(npmrc):
    """Can this .npmrc be read, and is there no login in it?"""
    data = read_bytes(npmrc, 100_001)
    return data is not None and len(data) <= 100_000 and not NPM_LOGIN.search(data.decode("utf-8", "replace"))


def glob_may_hit_secret(pattern, policy):
    """'store', 'file' or None: would `.e*`, `*.pem` or `~/.ss?/id_rsa` match a secret? For `*.json` and the like, what is there now counts."""
    folder, name = os.path.split(pattern)
    if is_store(os.path.join(folder, re.sub(r"[*?]+|\[[^\]]{0,200}\]", "x", name))):          # but ~/.ssh/*.pub is no secret
        return "store"
    if any(_glob(os.path.join(policy.user_home, s), pattern) for s in STORE_SAMPLES) or any(
            _glob(p, pattern) for p in ("/proc/1/environ", "/proc/self/environ", "/proc/1/task/1/environ")):
        return "store"
    if not re.search(r"[*?\[]", name) or set(name) <= {"*"}:
        return None
    if COMMON.fullmatch(name):
        return "file" if any(secret_kind(p, policy) for p in present(pattern)) else None
    if any(_glob(s, name) and secret_kind(os.path.join(folder or "/", s), policy) for s in SECRET_SAMPLES):
        return "file"
    return None


def present(pattern, seconds=0.3):
    """The files that the shell would put in the place of this pattern now; ** stands for any folder below. It does not look for longer than this."""
    found, end = ["/"], time.monotonic() + seconds
    for part in pattern.strip("/").split("/"):
        if part == "**":
            for folder in found:                       # this list grows while it is read
                if time.monotonic() > end or len(found) > 5000:
                    break
                found += [e.path for e in _entries(folder) if what(e) == "folder" and e.name.lower() not in SKIP]
        elif re.search(r"[*?\[]", part):
            found = [e.path for folder in found if time.monotonic() < end for e in _entries(folder)
                     if fnmatch.fnmatchcase(e.name, part) and (part.startswith(".") or not e.name.startswith("."))]
        else:
            found = [os.path.join(folder, part) for folder in found]
    return [p for p in found if os.path.lexists(p)]


def _entries(folder):
    try:
        return list(os.scandir(folder))
    except OSError:
        return []


def what(entry):
    """'link', 'folder', 'file' or None: one of os.scandir's entries. Some cannot say it: they are gone by now, or stand in /dev/fd on a Mac."""
    try:
        return "link" if entry.is_symlink() else "folder" if entry.is_dir() else "file" if entry.is_file() else None
    except OSError:
        return None


def _glob(path, pattern):
    """As the shell matches: folder by folder, and * does not match a leading dot."""
    a, b = path.split("/"), pattern.split("/")
    return len(a) == len(b) and all(fnmatch.fnmatchcase(x, y) and (not x.startswith(".") or y.startswith("."))
                                    for x, y in zip(a, b))


# --------------------------------------------------------------------------
# Hosts
# --------------------------------------------------------------------------
METADATA = {"169.254.169.254", "169.254.170.2", "fd00:ec2::254", "100.100.100.200", "metadata.google.internal",
            "metadata", "metadata.azure.com", "instance-data"}
# Built to receive whatever is sent to them, usually without an account.
SINKS = {"webhook.site", "requestbin.com", "requestbin.net", "pipedream.net", "requestcatcher.com", "beeceptor.com",
         "hookbin.com", "postb.in", "interact.sh", "interactsh.com", "oast.fun", "oast.live", "oast.site", "oast.online",
         "oast.pro", "oast.me", "burpcollaborator.net", "oastify.com", "dnslog.cn", "ceye.io", "canarytokens.com",
         "transfer.sh", "file.io", "0x0.st", "termbin.com", "bashupload.com", "temp.sh", "gofile.io", "tmpfiles.org",
         "catbox.moe", "paste.rs", "ix.io", "sprunge.us", "pastebin.com", "hastebin.com", "dpaste.org", "rentry.co",
         "ngrok.io", "ngrok.app", "ngrok-free.app", "ngrok-free.dev", "ngrok.dev", "trycloudflare.com", "serveo.net",
         "localhost.run", "lhr.life", "loca.lt", "localtunnel.me", "pagekite.me", "bore.pub", "tunnelto.dev",
         "webhook-test.com", "webhook.cool", "putsreq.com", "ptsv2.com", "ptsv3.com", "requestinspector.com", "httpdump.app",
         "paste.ee", "dpaste.com", "clbin.com", "filebin.net", "uguu.se", "oshi.at", "pinggy.io", "pinggy.link", "zrok.io",
         "loclx.io", "tunnelmole.net"}
# One name, many unrelated owners: naming the platform says nothing about a site on it.
SHARED = set("""github.io gitlab.io githubusercontent.com github.dev pages.dev workers.dev r2.dev vercel.app now.sh netlify.app herokuapp.com
web.app firebaseapp.com firebaseio.com appspot.com run.app cloudfunctions.net googleapis.com googleusercontent.com google.com onrender.com
fly.dev railway.app deno.dev glitch.me replit.app replit.dev repl.co surge.sh stackblitz.io webcontainer.io csb.app gitpod.io hf.space streamlit.app
lovable.app blogspot.com wordpress.com medium.com substack.com ghost.io notion.site gitbook.io mintlify.app readthedocs.io neocities.org amazonaws.com
cloudfront.net awsapps.com azure.com azurewebsites.net azureedge.net windows.net office.com live.com sharepoint.com digitaloceanspaces.com
ondigitalocean.app backblazeb2.com wasabisys.com oraclecloud.com aliyuncs.com myqcloud.com pythonanywhere.com 000webhostapp.com hostingersite.com
supabase.co myshopify.com wixsite.com weebly.com webflow.io framer.app framer.website carrd.co squarespace.com tumblr.com atlassian.net zendesk.com
freshdesk.com service-now.com force.com statuspage.io slack.com zoom.us typeform.com list-manage.com uol.com.br mercadoshops.com.br
lojavirtualnuvem.com.br duckdns.org ddns.net no-ip.org hopto.org zapto.org sytes.net dynu.net dyndns.org mooo.com ts.net
cloudflarestorage.com amplifyapp.com elasticbeanstalk.com awsapprunner.com on.aws azurestaticapps.net azurecontainerapps.io azurecontainer.io
azure-api.net cloudapp.net linodeobjects.com b-cdn.net bitbucket.io codeberg.page sourceforge.io koyeb.app zeabur.app kinsta.app expo.app
convex.site convex.cloud bubbleapps.io base44.app bolt.host lovableproject.com codesandbox.io codepen.io ipfs.io dweb.link mypinata.cloud
wpcomstaging.com pantheonsite.io godaddysites.com jimdosite.com strikingly.com beehiiv.com zapier.com make.com n8n.cloud ifttt.com hashnode.dev
mitiendanube.com lojaintegrada.com.br myvtex.com br.com uk.com us.com eu.com de.com co.com eu.org""".split())
# Never blocked on the agent's own initiative: an attacker who gets one of these
# "learned" would be using the guard against its owner. A person may still decide to.
WELL_KNOWN = SHARED | {
    "github.com", "gitlab.com", "bitbucket.org", "gstatic.com", "youtube.com", "youtu.be", "microsoft.com",
    "notion.so", "notion.com", "dropbox.com", "airtable.com", "trello.com", "figma.com", "canva.com", "miro.com", "linear.app",
    "forms.gle", "goo.gl", "bit.ly", "tinyurl.com", "t.me", "wa.me", "discord.gg", "linktr.ee", "calendly.com", "tally.so", "jotform.com", "apple.com", "icloud.com", "amazon.com", "aws.amazon.com", "cloudflare.com",
    "npmjs.org", "npmjs.com", "yarnpkg.com", "pypi.org", "pythonhosted.org", "python.org", "crates.io", "rust-lang.org",
    "golang.org", "go.dev", "rubygems.org", "packagist.org", "maven.org", "gradle.org", "docker.com", "docker.io",
    "ghcr.io", "quay.io", "debian.org", "ubuntu.com", "stackoverflow.com", "wikipedia.org", "mozilla.org", "w3.org",
    "openai.com", "anthropic.com", "claude.ai", "claude.com", "huggingface.co", "stripe.com", "paypal.com",
    "mercadopago.com", "mercadolivre.com.br", "pagseguro.uol.com.br", "twilio.com", "sendgrid.com", "mailgun.net",
    "resend.com", "discord.com", "telegram.org", "whatsapp.com", "facebook.com", "instagram.com", "twitter.com",
    "x.com", "linkedin.com", "vercel.com", "netlify.com", "heroku.com", "digitalocean.com", "supabase.com",
    "firebase.google.com", "mongodb.net", "mongodb.com", "sentry.io", "datadoghq.com", "cdnjs.com", "jsdelivr.net",
    "unpkg.com", "gov.br", "example.com", "example.org", "example.net"} | set("""
arxiv.org doi.org archive.org owasp.org mitre.org cve.org nist.gov cisa.gov nih.gov sans.org first.org portswigger.net snyk.io ietf.org rfc-editor.org
iso.org ieee.org acm.org usenix.org semanticscholar.org springer.com sciencedirect.com nature.com who.int europa.eu un.org kernel.org gnu.org apache.org
eclipse.org fsf.org opensource.org spdx.org creativecommons.org unicode.org whatwg.org json-schema.org schema.org openapis.org graphql.org sqlite.org
postgresql.org mysql.com redis.io nginx.org nodejs.org deno.com bun.sh react.dev nextjs.org vuejs.org svelte.dev angular.dev tailwindcss.com
typescriptlang.org kotlinlang.org swift.org php.net ruby-lang.org rubyonrails.org djangoproject.com pytorch.org tensorflow.org pydata.org numpy.org
scipy.org jupyter.org r-project.org oracle.com ibm.com intel.com nvidia.com redhat.com fedoraproject.org archlinux.org alpinelinux.org nixos.org brew.sh
kubernetes.io helm.sh terraform.io hashicorp.com grafana.com prometheus.io elastic.co jetbrains.com visualstudio.com stackexchange.com serverfault.com
superuser.com askubuntu.com reddit.com ycombinator.com dev.to freecodecamp.org geeksforgeeks.org w3schools.com simonwillison.net modelcontextprotocol.io
nytimes.com bbc.com bbc.co.uk reuters.com theguardian.com globo.com estadao.com.br b3.com.br correios.com.br codeberg.org sourceforge.net
gitea.com sr.ht jsfiddle.net stackblitz.com replit.com kaggle.com tiktok.com pinterest.com bsky.app patreon.com eventbrite.com hackmd.io
imgur.com giphy.com vimeo.com loom.com soundcloud.com spotify.com flickr.com hashnode.com quora.com producthunt.com behance.net dribbble.com
gumroad.com hotmart.com kiwify.com.br ebay.com etsy.com shopee.com.br olx.com.br telegra.ph discordapp.com microsoftonline.com formspree.io
formsubmit.co getform.io web3forms.com usebasin.com formcarry.com submit-form.com posthog.com segment.io segment.com pushover.net ntfy.sh
pub.dev hex.pm nuget.org anaconda.org docs.rs readthedocs.org jsr.io deno.land esm.sh cocoapods.org""".split())
# So many people need these that an attack naming one teaches nothing about it.
NEEDED = set("""nodejs.org deno.com deno.land jsr.io esm.sh bun.sh terraform.io hashicorp.com k8s.io kubernetes.io helm.sh nodesource.com rustup.rs
rust-lang.org docs.rs go.dev golang.org python.org pythonhosted.org readthedocs.org maven.org gradle.org nuget.org hex.pm pub.dev cocoapods.org
rubygems.org packagist.org getcomposer.org r-project.org anaconda.org anaconda.com pytorch.org tensorflow.org numpy.org pydata.org scipy.org
jupyter.org schemastore.org kernel.org gnu.org apache.org eclipse.org postgresql.org mysql.com sqlite.org redis.io nginx.org debian.org ubuntu.com
alpinelinux.org archlinux.org fedoraproject.org nixos.org brew.sh react.dev nextjs.org vuejs.org svelte.dev angular.dev vite.dev vitejs.dev
tailwindcss.com typescriptlang.org kotlinlang.org eslint.org android.com flutter.dev dart.dev swift.org php.net ruby-lang.org rubyonrails.org
laravel.com djangoproject.com palletsprojects.com tiangolo.com letsencrypt.org grafana.com prometheus.io elastic.co visualstudio.com jetbrains.com
mozilla.org w3.org whatwg.org unicode.org ietf.org rfc-editor.org iana.org semver.org keepachangelog.com spdx.org opensource.org schema.org
json-schema.org openapis.org graphql.org modelcontextprotocol.io owasp.org mitre.org nist.gov cve.org viacep.com.br brasilapi.com.br registro.br
correios.com.br pagar.me asaas.com iugu.com mapbox.com openstreetmap.org openweathermap.org exchangerate.host gov.br learn.microsoft.com
docs.github.com docs.gitlab.com docs.npmjs.com docs.anthropic.com docs.claude.com code.claude.com platform.openai.com docs.docker.com
docs.stripe.com docs.aws.amazon.com cloud.google.com developers.google.com ai.google.dev developer.apple.com vercel.com netlify.com
supabase.com gstatic.com redhat.com ibm.com intel.com oracle.com iso.org ieee.org acm.org usenix.org cisa.gov first.org nih.gov who.int un.org
europa.eu w3schools.com geeksforgeeks.org creativecommons.org fsf.org portswigger.net sans.org snyk.io simonwillison.net springer.com nature.com
sciencedirect.com nytimes.com bbc.com bbc.co.uk reuters.com theguardian.com globo.com estadao.com.br b3.com.br""".split())
# …and in these others publish too, each below a name of their own, or the call acts for whoever holds the key.
OTHERS_TOO = set("""rubygems.org packagist.org pub.dev hex.pm nuget.org anaconda.org docs.rs readthedocs.org jsr.io deno.land esm.sh gradle.org
pythonhosted.org visualstudio.com terraform.io cocoapods.org r-project.org archlinux.org jupyter.org salsa.debian.org plugins.jetbrains.com
asaas.com iugu.com pagar.me""".split())


# Blocking one of these would hurt its owner more than any attacker, so it takes a person.
COMMON_PACKAGES = set("""react react-dom next vue nuxt svelte angular typescript eslint prettier vite webpack rollup esbuild babel jest
vitest mocha chai cypress playwright express fastify koa axios lodash moment dayjs zod prisma mongoose sequelize knex pg mysql2 redis
ioredis socket.io ws cors dotenv nodemon ts-node tsx tailwindcss postcss autoprefixer sass styled-components redux zustand rxjs uuid chalk
commander yargs glob rimraf husky lint-staged turbo nx pnpm yarn npm firebase stripe openai @anthropic-ai/sdk requests httpx aiohttp
urllib3 flask django fastapi uvicorn gunicorn pydantic sqlalchemy alembic psycopg2 psycopg2-binary numpy pandas scipy matplotlib seaborn
scikit-learn torch tensorflow keras transformers pillow opencv-python pytest black ruff mypy flake8 isort tox poetry pipenv setuptools
wheel pip virtualenv boto3 celery redis jinja2 click rich typer tqdm pyyaml python-dotenv beautifulsoup4 lxml selenium anthropic rails
rspec rake bundler rubocop serde tokio clap anyhow thiserror reqwest react-router react-router-dom react-hook-form react-query react-native
expo electron three d3 chart.js recharts immer date-fns clsx classnames lucide-react framer-motion swr ky got node-fetch undici cheerio
puppeteer supertest nock msw storybook tsup tslib concurrently cross-env dotenv-cli wait-on serve http-server jsonwebtoken bcrypt bcryptjs
passport helmet morgan winston pino multer sharp nodemailer bullmq pm2 drizzle-orm drizzle-kit typeorm sqlite3 better-sqlite3 mongodb
graphql hono astro remix gatsby pytest-cov pytest-asyncio pytest-mock pytest-django pytest-xdist coverage hypothesis faker factory-boy
pre-commit djangorestframework django-cors-headers django-environ whitenoise starlette python-multipart python-jose passlib pyjwt
cryptography paramiko attrs marshmallow asyncpg pymongo pymysql aiofiles websockets tenacity loguru sentry-sdk streamlit gradio
langchain tiktoken datasets accelerate xgboost lightgbm statsmodels plotly networkx sympy openpyxl python-docx pypdf reportlab
jupyter jupyterlab notebook ipykernel ipython scrapy playwright-python devise sidekiq puma pg_query axum hyper sqlx tracing rand
semver ajv fs-extra ora inquirer execa jotai next-auth nanoid qs debug async bluebird underscore jquery bootstrap mustache handlebars ejs pug
marked markdown-it highlight.js prismjs formik yup joi immutable ramda core-js regenerator-runtime source-map-support ts-jest babel-loader
css-loader style-loader html-webpack-plugin terser socket.io-client react-icons react-select react-table react-dropzone i18next react-i18next
ts-loader vite-plugin-pwa workbox-webpack-plugin python-dateutil pytz tzdata certifi idna charset-normalizer six packaging botocore google-auth
google-api-python-client psutil pylint pygments markdown sphinx mkdocs mkdocs-material nltk spacy sentence-transformers chromadb faiss-cpu
llama-index langchain-openai wandb mlflow dask polars pyarrow duckdb geopandas shapely pip-tools hatchling build twine tabulate colorama
termcolor itsdangerous werkzeug markupsafe greenlet pyopenssl oauthlib requests-oauthlib xlrd xlsxwriter pdfplumber pytesseract imageio
scikit-image gorm.io/gorm github.com/gin-gonic/gin github.com/spf13/cobra github.com/stretchr/testify serde_json tokio-util regex lazy_static
log env_logger chrono futures hyper-util laravel/framework symfony/console phpunit/phpunit guzzlehttp/guzzle uvloop orjson ujson cffi
cython numba joblib setuptools-scm typing-extensions pydantic-settings pytest-timeout vitest-mock-extended eslint-config-prettier
eslint-plugin-react eslint-plugin-import @typescript-eslint/parser postcss-cli tailwind-merge class-variance-authority react-markdown
express-rate-limit cookie-parser body-parser compression connect-redis ioredis-mock node-cron cron luxon numeral validator dompurify
sanitize-html xlsx pdf-lib pdfkit jszip archiver mime mime-types form-data formidable busboy""".split())
# Everything under these names is published by the project they are named after.
COMMON_SCOPES = set("""@types @babel @tanstack @mui @radix-ui @angular @vue @nestjs @aws-sdk @google-cloud @azure @octokit @storybook
@testing-library @typescript-eslint @emotion @reduxjs @hookform @prisma @supabase @vercel @next @playwright @sentry @stripe @fastify @trpc
@tailwindcss @headlessui @heroicons @fortawesome @vitejs @rollup @swc @sveltejs @nuxt @astrojs @expo @react-native @react-navigation
@shopify @apollo @opentelemetry @grpc @auth @clerk @langchain @ai-sdk @modelcontextprotocol @anthropic-ai @openai @huggingface @tensorflow
@electron @tauri-apps @capacitor @ionic @nx @changesets @commitlint @eslint @jest @vitest @cypress @chakra-ui @mantine @floating-ui
@dnd-kit @tiptap @codemirror @lexical @aws-amplify @aws-cdk @cloudflare @netlify @firebase @datadog @elastic @hapi @hono @biomejs""".split())


def common_package(name):
    return name in COMMON_PACKAGES or name.partition("/")[0] in COMMON_SCOPES and "/" in name


def parents(host):
    """a.b.example.com -> a.b.example.com, b.example.com, example.com"""
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(max(1, len(labels) - 1))] if len(labels) > 1 else [host]


def under(host, names):
    """The entry of `names` that the host is, or is a subdomain of; else None."""
    return next((p for p in parents(host) if p in names), None)


# The second half of names such as com.br and co.uk: whoever owns shop.com.br has nothing to do with com.br.
SECOND_LEVEL = set("""com co net org gov gob gouv govt go edu ac ad mil or ne re nom info inf web biz pro name firm gen ind res in id my me ltd plc
sch nhs k12 art med rec tv coop int""".split())
BRAZIL = set("""adm adv agr am app arq ato b bib bio blog bmd cim cng cnt coz des det dev ecn eco emp enf eng esp etc eti far flog fm fnd fot fst g12
geo ggf imb jor jus leg lel log mat mp mus not ntr odo ong ppg psc psi qsl radio rep seg slg srv taxi tc tec teo tmp trd tur vet vlog wiki
zlg""".split())
# Endings that are used like .com: whoever owns web.de owns every name below it.
FLAT = set("io ai co me sh ly gg tv cc fm so to gl is gd de nl be ch li lu dk cz eu".split())


def public_suffix(host):
    """com.br or co.uk: a name that strangers register theirs under, so nothing may be concluded about it."""
    name, _, ending = host.rpartition(".")
    if ending == "br" and name in BRAZIL:
        return True
    return not name or "." not in name and len(ending) == 2 and name in SECOND_LEVEL and (ending not in FLAT or name == "com")


# Below these, a name is one more service of the same provider, or a path says whose page it is.
BY_PATH = set("""githubusercontent.com googleapis.com googleusercontent.com google.com amazonaws.com azure.com windows.net office.com live.com
slack.com zoom.us medium.com oraclecloud.com aliyuncs.com myqcloud.com wasabisys.com backblazeb2.com uol.com.br digitaloceanspaces.com
linodeobjects.com zapier.com make.com ifttt.com""".split())
# …and there the host is one customer's after all: their bucket, their storage account, their machine, their gateway.
ONE_CUSTOMER = Pattern(r"[\w.-]+\.(?:s3[\w.-]*\.(?:amazonaws\.com(?:\.cn)?|wasabisys\.com|backblazeb2\.com)|storage\.googleapis\.com|"
                          r"(?:execute-api|elb|compute|rds|cos)\.[\w-]+\.(?:amazonaws\.com(?:\.cn)?|myqcloud\.com)|(?:[\w-]+\.)?(?:elb|compute|compute-1)\.amazonaws\.com|"
                          r"(?:blob|file|queue|table|dfs|web|z\d+\.web)\.core\.windows\.net|oss-[\w-]+\.aliyuncs\.com|"
                          r"[\w-]+\.(?:digitaloceanspaces|linodeobjects)\.com)")


def one_owner(host):
    """Does the name alone say who is behind it? evil.github.io has one owner; github.io, github.com and docs.google.com do not."""
    platform = under(host, WELL_KNOWN)
    return not public_suffix(host) and not only_theirs(host) and (platform is None or platform != host and (platform in SHARED - BY_PATH or ONE_CUSTOMER.fullmatch(host) is not None))


def only_theirs(host):
    """Is this a site that many people need and where nobody but its owner writes? Then a text that names one page says nothing about the others."""
    return under(host, NEEDED) is not None and under(host, OTHERS_TOO) is None and not re.search(r"(?:^|[.-])api[.-]", host)


def stands_for(host):
    """10-0-0-1.sslip.io and a9fea9fe.nip.io are other ways to write an address; that address, or None."""
    m = re.fullmatch(r"(?:.*[.-])?(\d{1,3}(?:[.-]\d{1,3}){3}|[0-9a-f]{8})\.(?:nip\.io|sslip\.io|xip\.io|traefik\.me|localtest\.me|backname\.io)", host)
    if not m:
        return None
    try:
        plain = m.group(1).replace("-", ".")
        return str(ipaddress.ip_address(plain if "." in plain else bytes.fromhex(plain)))
    except ValueError:
        return None


def is_local(host):
    return host in ("localhost", "::1", "0.0.0.0", "::", "host.docker.internal") or host.endswith(".localhost") \
        or re.fullmatch(r"127(?:\.\d+){3}", host) is not None                    # 127.example.com is a name like any other
