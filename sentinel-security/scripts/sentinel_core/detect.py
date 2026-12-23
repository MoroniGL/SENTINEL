"""What the text says: secrets, instructions aimed at the agent, indicators
(hosts, addresses, packages) and signatures of known attack wording.

Detection here never blocks anything by itself. It marks passages, and the
rules in decide.py act only when the agent tries to use something that came
from a marked passage. A page that explains prompt injection can be read, quoted
and discussed like any other.
"""
from __future__ import annotations

import base64
import bisect
import functools
import html
import ipaddress
import itertools
import json
import posixpath
import re
import socket
import urllib.parse

from . import places
from .common import UNSAFE, Pattern, clean, digest, fold

# --------------------------------------------------------------------------
# Secrets
# --------------------------------------------------------------------------
SECRETS = [(name, Pattern(rx)) for name, rx in (
    ("private key", r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY-----"),
    ("AWS access key", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})\b"),
    ("GitLab token", r"\bglpat-[A-Za-z0-9_-]{20,64}"),
    ("Slack token", r"\bxox[abeoprs]-[A-Za-z0-9-]{10,250}"),
    ("Slack webhook", r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}"),
    ("Anthropic key", r"\bsk-ant-[A-Za-z0-9_-]{24,250}"),
    ("OpenAI key", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,250}"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("Stripe key", r"\b[rs]k_live_[A-Za-z0-9]{16,250}"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("PyPI token", r"\bpypi-[A-Za-z0-9_-]{50,250}"),
    ("SendGrid key", r"\bSG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,64}"),
    ("signed token", r"\beyJ[A-Za-z0-9_-]{10,400}\.eyJ[A-Za-z0-9_-]{10,4000}\.[A-Za-z0-9_-]{10,1000}"),
    ("password in a URL", r"\b[a-z][a-z0-9+.-]{1,20}://[^/\s:@'\"]{1,64}:[^/\s:@'\"$<{*]{6,128}@"),
)]


# What every visitor of a web page gets anyway: the key of a Firebase app or of a map. The key for Gemini looks the same and is a secret:
# so this only counts for what stands beside the key in a file.
_WEB_KEY = Pattern(r"firebaseapp\.com|firebasestorage|messagingSenderId|FirebaseOptions|mobilesdk_app_id|google_app_id|maps\.googleapis\.com|geo\.API_KEY")
_FOR_A_MAP = Pattern(r"https://maps\.google(?:apis)?\.com/[^\s\"'<>]*[?&]key=$")
# postgres://postgres:postgres@db:5432/app: what the image of a database is started with on this machine.
_DEFAULTS = Pattern(r"://([^/\s:@]+):(?:\1|postgres|password|passw0rd|secret|admin|root|guest|changeme|test|dev|local)@(?:localhost|127\.0\.0\.1|[\w-]+)(?=[:/\s\"']|$)", re.I)


def find_secret(text, kept=False):
    """Name of the first credential in the text, or None. Documentation examples do not count, nor what is public or a well-known default.
    `kept`: the text goes into a file, and nowhere else."""
    for name, rx in SECRETS:
        for m in rx.finditer(text):
            if not re.search(r"(?i)example|x{6}|\*{4}|<|redacted|placeholder", m.group(0)) and not (
                    name == "Google API key" and (kept and _WEB_KEY.search(text, max(0, m.start() - 600), m.end() + 600) or _FOR_A_MAP.search(
                        text, max(0, m.start() - 600), m.start())) or name == "signed token" and _for_everybody(m.group(0)) or
                    name == "password in a URL" and _DEFAULTS.search(text, m.start(), m.end() + 80)):
                return name
    return None


def _for_everybody(token):
    """The "anon" key of a Supabase project is made for web pages, and John Doe is the sample of jwt.io."""
    try:
        claims = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
    except (ValueError, RecursionError):
        return False
    return isinstance(claims, dict) and (claims.get("role") == "anon" or claims.get("sub") == "1234567890")


# The rest of this section keeps what may be a secret out of records and messages. It is too eager to act on.
_KEY_BODY = Pattern(r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]{1,40}-----|\Z)", re.S)
# The login in postgres://me:X@db.example or https://X@git.example; "https://h.example:8443/a@b" has a port there, not a password.
_LOGIN = Pattern(r"(?<=://)(?:[^\s/:@'\"`<>]{0,64}:(?!\d{1,5}[/?#])([^\s'\"`<>]{1,300})|([^\s/:@'\"`<>]{1,300}))@")
# A name that may hold a secret (in folded text), and what can stand between a name and its value.
_NAMED = Pattern(r"(?<![\w.-])[\w.-]{0,60}?(?:pass|pwd|pw(?![a-z])|secret|token|key|cred|auth|senha|contrasena|clave|chave|cookie|jwt|bearer|sess|"
                    r"signature|(?:sig|sid|otp|pat)(?![a-z])|(?<=[?&])code)[\w.-]{0,40}+")
_IS = Pattern(r"""["'\\\])]{0,5}[ \t]{0,20}(?::=|=>|[=!]={1,2}|=|:(?!:))(?:[ \t]|\\ ){0,20}|["']\s+value=(?=["'])|"""
                 r"""["'],[ \t]{0,3}(?=["'])|\([ \t]?(?=["'`])|>(?=[^<>\s"'][^<>\n]{0,300}</)""")
_SAID = Pattern(r"""["'`*_]{0,3}(?:\s+(?:for|of|to|on|in|from|do|da|de|del|para|no|na|la|el|en)\b(?:\s+[\w.@/-]{1,40}){1,4}?)??"""
                   r"""(?:\s+(?:is|are|was|e|es|era|sera)\b\s*:?|\s*[:=])\s*""")
_ALWAYS = Pattern(r"(?!tik)\w*(?:password|passwd|passphrase|passcode|passwort|senha|contrasena|secret|token|(?:api|auth|secret|access|private)key|"
                     r"credential|jwt|bearer|authorization)\d*|(?!by|com|encom|tres|sur|over|under)\w*pass\d*|\w*pwd?\d*|cookie|psk")
_MAYBE = Pattern(r"\w*(?:key|token|secret|credential|cookie|password)s?|auth|creds?|clave|chave|sig|signature|sess(?:ion)?(?:id)?|\w*sessid|"
                    r"sid|otp|pat|code")
_KEY_FOR = set("""api access account private secret signing sign encryption encrypt storage shared license app application subscription master
service role admin auth consumer hmac webhook deploy session gateway rediscli""".split())
# After the secret word these say that the value is only about it (password_file, token_limit), and before it that it is a switch or public.
_ABOUT = set("""file filename path dir directory folder type id identifier name limit length len size count max min num number total ttl timeout
expiry expire expiration age day hour minute second url uri endpoint host port env var variable stdin fd prompt field header format policy provider
server service check test usage budget algorithm alg method mode scope enabled disabled arn version hint label placeholder strength rotation index
column row pattern separator input button form page view handler error message status state event schema model table kind source ref from created
updated changed at date time cache store helper manager word board frame map scheme required optional through thru jar on unsafe skip verification
cert certificate ca rm refresh param period prefix suffix command action setting option config claim""".split())
_SWITCH = set("""no without with skip disable enable allow use require requires wait for max min num number total count public publishable primary
foreign sort partition cache idempotency recv ask has is rate""".split())
# What stands where a secret could be and is none: variables, placeholders, words such as `true`.
_REFERENCE = Pattern(r"\{%[^{}]{0,200}%\}|\$?\{\{[^{}]{0,200}\}\}|\$\{[^{}]{0,200}\}|\$\([^()]{0,300}\)?|\$\w+|%\w{1,60}%|%[sdq](?!\w)|"
                        r"<[^<>\s][^<>]{0,80}>|\{[A-Za-z_.]{0,60}\}|\[[\w -]{2,40}\]|(?:\*|x|X|\u2022){3,}|\.{3}|\u2026")
_NO_SECRET = Pattern(r"(?:true|false|yes|no|on|off|null|none|nil|undefined|required|optional|str|string|text|bool|boolean|int|integer|number|any|"
                        r"object|unknown|never|default|auto|env|stdin|prompt|password|passwd|pass|pwd|secret|token|key|basic|bearer|digest|oauth2?|"
                        r"jwt|missing|invalid|expired|empty|hidden|redacted|self|include|omit|same-origin|read|write|flag|option|"
                        r"is|to|the|with|and|or|for|from|instead|if|not|can|\d{1,3}|your[a-z_ -]*|(?:id|src|source|type|env)=.*)?", re.S)
_ENV_NAME = Pattern(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")
_TERM = Pattern(r"(?i)(?:base-?\d\d|sha-?\d+|md[2456]|aes-?\d*|[rhep]s\d{3}|rsa-?\d*|ed25519|x25519|p-?256|utf-?\d+|oauth-?2?|x509|http/?\d|"
                   r"argon2\w*|pbkdf2|v\d+|\d+(?:\.\d+)+|\d+-?[A-Za-z]\w{0,9}|1password|auth0|python\d*|node\d*|ipv\d|s3|ec2|k8s|i18n)(?:[-_.'].*)?")
_PATH = Pattern(r"(?:~|\.{1,2}|[\w@+.-]+|[A-Za-z]:)?(?:[/\\][\w@+.-]*)+|"
                   r"[\w.-]+\.(?:pem|key|crt|cer|pub|json|ya?ml|txt|env|jks|p12|pfx|gpg|asc|py|js|ts|sh|cred|kbx|sig|der|csv|toml)")
_MARK = Pattern(r"\\{0,8}[\"'`]")
_WORD = Pattern(r"(?:\[[\w -]{2,40}\]|\\[^\n]|\$\([^()\n]{0,300}\)?|[^\s\"'`\\;&|<>()])*")
_JOINED = Pattern(r"(?:\\[^\n]|'[^'\n]*'|\"[^\"\n]*\"|[\w$])(?:\\[^\n]|'[^'\n]*'|\"[^\"\n]*\"|[^\s\"'`\\;&|<>(),{}\[\]])*")
_REST_OF_LINE = Pattern(r"[^\r\n\"']*")
_ENOUGH = 400                # characters of a value that show whether it is a secret
_FIELD = Pattern(r"(?:[&;]|\s+)[\w.\[\]-]{1,60}=")
_FIELD_FIRST = Pattern(r"[\w.-]{1,80}=")
_MARK_BEFORE = Pattern(r"\\{0,8}[\"'`]\Z")
_ARGUMENT = Pattern(r"[(\[]\s?[\"']\Z")              # set("password", "X"), not {"kind": "secret", "name": "X"}
_NEXT = Pattern(r"[ \t]+(?:\\\n[ \t]*)?(?=[^\s-])")
_HEADER = Pattern(r"(?:proxy-)?authorization|(?:set-)?cookie")
_SCHEME = Pattern(r"(?i)(?:bearer|basic|token|digest|api-?key|negotiate|bot|oauth|jwt|aws4-hmac-sha256)(?:\s|\\ )+")
_PAIR = Pattern(r"\(?\s*([\"'])[^\"'\n]{0,100}\1\s*,\s*(?=[\"'])")              # auth=("me", "password")
_CODE = Pattern(r"[A-Za-z_]\w*(?:(?:\?\.|\.|::|->)[A-Za-z_]\w*)*[(\[]|[A-Za-z_]+(?:(?:\?\.|\.|::|->)[A-Za-z_]+)+(?![^\s,;)])")
_LINE_START = Pattern(r"(?i)(?:^|\n)[ \t>*#+-]*(?:(?:export|set|const|let|var|final|public|private|static|string|"
                         r"the|your|my|a|o|sua|minha|la|el|tu|mi)[ \t]+)*[\"']?\Z")
_LINE_END = Pattern(r"[,;})]*[ \t]*(?:#|\r?\n|\Z|(?:and|e|y)\s)")
_PASSWORD = Pattern(r"passw|passphrase|passcode|pwd|senha|contrasena")
# "The password is wrong" and "a senha é obrigatória" say something about it, "the password is flamengo" says what it is.
_STATE = Pattern(r"\w*(?:ed|en|ing|ble|ive|ary|ente?|[ai]d[ao]|ri[ao]|[ou]s[ao]|ic[ao])|(?:in)?(?:valid|correc?t|secur|segur)\w*|(?:re)?set|"
                    r"wrong|weak|strong|short|longa?|old|new|same|gone|lost|safe|blank|public|private|unique|random|simples?|good|bad|here|there|"
                    r"yours?|mine|forte|fuerte|fraca|debil|curta|corta|larga|nova|nueva|antigu?a|mesma|misma|igual|vazia|vacia")
# Programs that take a password in a short option: the program, and the option with what stands before the password.
_RUN = r"(?:[^'\"\\;|&\n]|\\[\s\S]|'[^']{0,2000}'|\"(?:[^\"\\]|\\.){0,2000}\"|['\"])*"
_COMMAND = Pattern(_RUN)
_PORT = r"(?!(?:[\d.]+:)*\d{1,5}(?:-\d+)?(?:/\w+)?(?:\s|$))"              # docker run --name mysql -p 3306:3306
_SHORT = [(Pattern(r"(?<![\w.:-])(?:%s)(?![\w-])" % program), Pattern(r"\s(?:%s)(?=[^\s-])" % option)) for program, option in (
    (r"(?:mysql|mariadb)[\w-]*|7z[ar]?|rar|unrar", r"-p" + _PORT),
    (r"login|upload|publish|sshpass|mongo\w*|cqlsh|altool|unlock-keychain|chpasswd", r"-p ?(?!ssh\b|https\b)" + _PORT + r"|<<< ?"),
    (r"sqlcmd|bcp|zip|unzip|mosquitto_\w+|ipmitool", r"-P ?"),
    (r"(?:redis|valkey|keydb)-cli", r"-a "),
    (r"ldap\w+|add-\w+-password", r"-w "),
    (r"ssh-keygen", r"-[NP] "),
    (r"curl|wget|https?|xh|etcdctl|lftp|smbclient", r"(?:-\w*[uU]|--(?:proxy-)?user|-a|--auth)[ =]?[\"']?[^\s\"':,%]*[:,%]"),
    (r"curl", r"-b (?=\S+=)"),
    (r"sqlplus|sqlcl|sqlldr|expdp|impdp|rman", r"(?:\w+=)?[\w$#]{1,30}/"),
    (r"openssl", r"pass:"),
    (r"secrets?|SecureString", r"(?:-b|--body|--(?:\w+-)*(?:value|string))[ =]"),
    (r"(?i:user\s[^\n;]{1,90}?\sidentified(?: with \S{1,40})? (?:by|as)(?= [\"']))", r"(?=[\"'])"),
)]
_PIPED = Pattern(r"(?<![\w.-])(?:echo|printf)\s(%s)(?:\|&?(%s))?" % (_RUN, _RUN))
_TAKES = Pattern(r"-stdin\b|--with-token\b|\b(?:login|auth|chpasswd|base64)\b|\bsudo\b.{0,200}?\s-\w{0,9}S|\bsecret (?:set|put|add|create)\b|\s-pass stdin\b")
_ECHOED = Pattern(r"(?:\\.|'[^']*'|\"(?:[^\"\\]|\\.)*\"|[^\s\"'\\])+")
_RANDOM = Pattern(r"(?<![\w+/-])[A-Za-z0-9+/_-]{20,}={0,2}")
_PLAIN_ID = Pattern(r"(?i)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|\b0x[0-9a-f]{40}\b|\bsha\d{3}-[a-z0-9+/]{40,}={0,2}")
_HASH_BEFORE = Pattern(r"(?i)(?:\b(?:git|docker|podman|notary)[\s/][^\n;|&]{0,80}|\b(?:sha-?\d*|rev(?:ision)?|ref|hash|etag|none-match|tree|"
                          r"blobs?|compare|md5|fingerprint|recv-keys?|merge)\b\W{0,3}(?:\w{1,20}\W{1,3}){0,2}|"
                          r"(?:commits?|digest|checksum|integrity)\W{1,3}|gist[\w.]*/\S{0,80}|[@#^]|\.\.)\Z")


@functools.lru_cache(2048)
def _holds_secret(name):
    """2 when what this name holds is a secret, 1 when it is one only if it looks like one, else 0."""
    words = re.findall(r"[a-z]+\d*", re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", name).lower())
    last = max((i for i, w in enumerate(words) if _ALWAYS.fullmatch(w) or _MAYBE.fullmatch(w)), default=None)
    if last is None or _ABOUT & {x for w in words[last + 1:] for x in (w, w.rstrip("s"))} or _SWITCH & set(words[:last]):
        return 0
    return 2 if any(_ALWAYS.fullmatch(w) for w in words[:last + 1]) or words[last] in ("key", "auth") and _KEY_FOR & set(words[:last]) else 1


def is_random(word, least=20, average=3):
    """Do small letters, capitals and digits change places all the time, as they do in no word or name?"""
    parts = re.findall(r"[A-Z]?[a-z]+|[A-Z]+|\d+", word)
    if word.isalnum():
        average += 0.5 if len(word) > 30 else 0
    elif not any(p.isdigit() for p in parts):
        return False             # db-user-pass is only short words
    return len(word) >= least and len("".join(parts)) < average * len(parts)


def _is_mixed(word):
    """The same for a longer string with - _ + / in it: small letters, capitals and digits all the way, and no real word."""
    return is_random(word, 32, 2.5) and re.search("[a-z]", word) and re.search("[A-Z]", word) and not re.search("[a-z]{7}|[A-Z]{7}", word)


def _is_path(value):
    return _PATH.fullmatch(value) and not is_random(value, 12, 3.5)


def _is_no_secret(name, value):
    """A variable, a placeholder, a word such as `true`, an address, or the file that holds the secret."""
    rest = _REFERENCE.sub("", value).strip(" \t'\"`\\,.;:()[]{}@=")
    return (_NO_SECRET.fullmatch(rest.lower()) or re.match(r"\w+://", rest) or _ENV_NAME.fullmatch(rest) and not is_random(rest, 12, 3.5)
            or _is_path(rest) and ("key" in name.lower() or re.match(r"\$|[.~]{0,2}/", value)))


def _looks_secret(word):
    """In running text: letters with digits, or a long number, that is no size, version, file or technical term."""
    word = word.strip("'\"`.,;:!?()*_")
    return (len(word) > 3 and (re.search(r"\d", word) and re.search("[A-Za-z]", word) or word.isdigit())
            and not _TERM.fullmatch(word) and not _is_path(word))


def _is_answer(text, start, end):
    """In "the password is X and …": is X all that is said, and not a word such as `wrong`?"""
    word = fold(text[start:end])
    if word[-1:] not in ".,;!" and not _LINE_END.match(text, end):
        return False
    word = word.strip(".,;!")
    return re.fullmatch("[a-z]{4,30}", word) and not _STATE.fullmatch(word) and not _PASSWORD.search(word)


def _closes(text, at):
    """Does this quote mark end a string rather than begin one? `read -p "Password: " x`"""
    mark, line = text[at], text[max(text.rfind("\n", max(0, at - 300), at) + 1, at - 300, 0):at]
    return mark in "'\"" and len(re.findall(r"(?<![\w\\])%s|(?<!\\)%s(?!\w)" % (mark, mark), line)) % 2 == 1


def _value(text, at, enclosing="", line=False, most=None):
    """(start, end) of the value that begins here. `enclosing`: the quote mark before its name, which ends the value too.
    `most`: read no more than so many characters."""
    own = None if enclosing else _MARK.match(text, at)
    if own and _closes(text, at):
        return at, at
    mark, start = enclosing or own and own.group(0), own.end() if own else at
    scheme = _SCHEME.match(text, start)
    start = scheme.end() if scheme else start
    stop = min(len(text), start + (most or 4000))
    if not mark:
        return start, (_REST_OF_LINE if line else _WORD).match(text, start, stop if most else len(text)).end()
    end = text.find(mark, start, stop)
    while end > 0 and text[end - 1] == "\\":
        end = text.find(mark, end + 1, stop)
    if end < 0:
        return start, _REST_OF_LINE.match(text, start, stop if most else len(text)).end()
    more = _JOINED.match(text, end + 1) if own and mark in ("'", '"') else None
    if more:                     # 'it'\''s' is one word
        return at, more.end()
    field = _FIELD.search(text, start, end) if enclosing and not line else None
    return start, field.start() if field else end


def _named(text, folded):
    """The values in DB_PASSWORD=…, --api-key …, "client_secret": "…", Authorization: …, and in "the password is …"."""
    done = inside = 0            # a value may hold another name, AUTH=user=me,password=X, but no third one
    for m in _NAMED.finditer(folded):
        a, b = m.span()
        if a < done:
            continue
        name, given = text[a:b] if text[a:b].isascii() else folded[a:b], _IS.match(text, b)
        option, sign = name[0] == "-", given.group(0) if given else ""
        level = _holds_secret(name.rpartition(".")[2] if "(" in sign else name)                        # token.startsWith("x")
        if not level or "," in sign and not _ARGUMENT.search(text, max(0, a - 12), a):
            continue
        said = given or (_NEXT if option else _SAID).match(folded, b)
        password = _PASSWORD.search(folded[a:b])
        answer, password = said and password, option or given or password
        if not said and not option and folded[a:b] != "pass":                                          # "pass `x` to it"
            said, level = _NEXT.match(folded, b), level if password else 1
        if not said:
            continue
        header = (":" in sign and _HEADER.fullmatch(folded, a, b)
                  and (_SCHEME if "auth" in folded[a:b] else _FIELD_FIRST).match(text, given.end()))
        before = _MARK_BEFORE.search(text, max(0, a - 9), a) if sign and sign[0] not in "\"'\\" else None
        pair = _PAIR.match(text, said.end()) if re.search("auth|cred", folded[a:b]) else None
        place = text, pair.end() if pair else said.end(), before.group(0) if before else "", header
        start, end = _value(*place, most=_ENOUGH)
        done, inside, value = end if a < inside else 0, end, text[start:end]
        if _is_no_secret(name, value):
            continue
        own, one = _MARK.match(text, said.end()) and not before, not re.search(r"\s", value)
        scope, tight = sign == ":", sign not in ("", ":") and sign.strip() == sign                     # `npm run token:refresh`
        if level == 1 and not pair:
            hide = one and is_random(value, 12, 3.5)
        elif option or header or pair or own and (given or one and password) or before and (tight or one and not scope):
            hide = not (own and not one and text[start - 1] == "`")                                    # `cat file` is a command
        elif _CODE.match(text, start):
            hide = False
        else:
            hide = (tight or given and _LINE_START.search(text, max(0, a - 60), a) and _LINE_END.match(text, end)
                    or _looks_secret(value.split()[0]) or answer and _is_answer(text, start, end))
        if hide:
            done = _value(*place)[1] if len(value) == _ENOUGH else end                                 # now to its very end
            yield start, done


def _after_options(text):
    """The passwords in `mysql -pX`, `curl -u me:X`, `echo X | docker login --password-stdin` and the like."""
    for program, option in _SHORT:
        end = 0
        for m in program.finditer(text):
            if m.start() >= end:
                end = _COMMAND.match(text, m.end()).end()
                yield from (_value(text, o.end()) for o in option.finditer(text, m.end(), end))
    for m in _PIPED.finditer(text):
        if m.group(2) and _TAKES.search(m.group(2)):
            yield from (w.span() for w in _ECHOED.finditer(text, m.start(1), m.end(1)) if not re.match(r"-[neE]+$|[\"']?%s", w.group(0)))


def _random_words(text):
    """Long strings in which letters and digits change places all the time. UUIDs, commits and digests are plainly ids and stay."""
    for m in _RANDOM.finditer(text):
        word, at = _PLAIN_ID.sub(lambda i: "/" * len(i.group(0)), m.group(0)), m.start()
        for part in [word] if word.count("/") < 4 and _is_mixed(word) else word.split("/"):
            end = at + len(part)
            if (_is_mixed(part) or any(is_random(p) for p in re.split("[-_+=]", part))) and not (
                    re.fullmatch("[0-9a-fA-F]+", part) and _HASH_BEFORE.search(text, max(0, at - 90), at)):
                yield at, end
            at = end + 1


def _secrets_in(text):
    """(start, end, what it is) of everything that may be a credential. They may overlap."""
    for name, rx in SECRETS:
        if name != "password in a URL":          # _LOGIN finds more of them and leaves the rest of the address readable
            yield from (m.span() + (name,) for m in (_KEY_BODY if name == "private key" else rx).finditer(text))
    for m in _LOGIN.finditer(text):
        if m.group(1) or is_random(m.group(2), 12, 3.5):
            yield m.span(m.lastindex) + ("hidden",)
    yield from (span + ("hidden",) for span in _named(text, _fold_keep_length(text)))
    yield from ((a, b, "hidden") for a, b in _after_options(text))
    yield from (span + ("hidden",) for span in _random_words(text))


def hidden_in(text):
    """[start, end, what it is] of everything that may be a credential, in order, and joined where two of them touch."""
    spans = []
    for a, b, what in sorted(_secrets_in(text)):
        if a == b or what == "hidden" and _is_no_secret("", text[a:b]):
            continue
        if spans and a <= spans[-1][1]:
            spans[-1] = [spans[-1][0], max(b, spans[-1][1]), what if spans[-1][2] == "hidden" else spans[-1][2]]
        else:
            spans.append([a, b, what])
    return spans


def redact(text):
    """The text with a note such as [hidden] or [GitHub token] in place of everything that may be a credential.

    It goes by the place (--password X, Authorization: X, "the password is X") and by the look. What it cannot find is a
    password made of ordinary words that stands where nothing says so."""
    spans = hidden_in(text)
    ends = [0] + [b for _, b, _ in spans]
    return "".join("%s[%s]" % (text[end:a], what) for end, (a, _, what) in zip(ends, spans)) + text[ends[-1]:]


def safe_line(text, limit=200):
    """For the journal and for messages: no secrets, no control characters, bounded."""
    text = str(text)
    if len(text) > 4000:
        text = text[:4000].rsplit(None, 1)[0]    # half a token would no longer look like one
    return clean(redact(text), limit)


# --------------------------------------------------------------------------
# Hosts, addresses, packages
# --------------------------------------------------------------------------
# [![badge](https://a.example/b.svg)](https://github.com/owner/repo) holds two. Nothing else ends an address early: a program reads on, too.
URL = Pattern(r"(?i)\b(?:https?|wss?|ftps?|sftp|ssh|git|git\+https|git\+ssh)://(?:[^\s\"'<>`|{}\]]|\](?!\([\w+]{2,9}://)){1,2000}")
HOST = Pattern(r"(?<![\w@.-])(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62})\.){1,8}[A-Za-z][A-Za-z0-9-]{1,24}(?![\w-])")
EMAIL = Pattern(r"(?<![\w.+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}\b")
IPV4 = Pattern(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])")
USER = Pattern(r"(?<=://)[^\s/?#\"'<>`]{1,300}@")                     # me:X@ in postgres://me:X@db.example, up to the host
# The name may be missing, so that a search never starts again inside the options it has already read.
INSTALL = Pattern(r"(?i)\b(?:(?:npm|pnpm|yarn|bun|pip3?|pipx|uv|gem|cargo|go|brew|composer)\s+(?:pip\s+)?(?:install|i|add|get|require|run)"
                     r"|npx|uvx|bunx|pnpx)\s+(?:-[\w=-]+\s+)*([@\w][\w@./-]{0,100})?")


def numeric_host(host):
    """The address behind forms such as 2130706433, 0x7f.1 or ::ffff:127.0.0.1; else None."""
    h = host.strip("[]").split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        if not re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|\d+)(?:\.(?:0[xX][0-9a-fA-F]+|\d+)){0,3}", h):
            return None
        try:
            ip = ipaddress.ip_address(socket.inet_aton(h))
        except (OSError, ValueError):
            return None
    if ip.version == 4:
        return ip
    # ::a.b.c.d, ::ffff:0:a.b.c.d and 64:ff9b::a.b.c.d end in the address they stand for.
    inside = int(ip) >> 32 in (0, 0xffff0000, 0x64ff9b << 64) and int(ip) & 0xffffffff > 1
    return ip.ipv4_mapped or ip.sixtofour or (ipaddress.IPv4Address(int(ip) & 0xffffffff) if inside else ip)


def host_of(url):
    """Host a URL really points to, normalized; None when readers would disagree about it."""
    url = str(url).strip()
    if re.search(r"[\x00-\x20\\\u2026$`{}]", re.split(r"[/?#]", url.split("://", 1)[-1], maxsplit=1)[0]):
        return None
    if "://" not in url:
        url = "http://" + url.lstrip("/")
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
    except ValueError:
        return None
    if not host or parts.netloc.count("@") > 1:
        return None
    return normal_host(host)


def normal_host(host):
    host = host.strip().rstrip(".").lower()
    ip = numeric_host(host)
    if ip is not None:
        return str(ip)
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    return host if re.fullmatch(r"[a-z0-9_.-]{1,253}", host) else None


# Folders that all customers of a platform share: docs.google.com/forms/d/e/ID, discord.com/api/webhooks/ID.
EVERYBODYS = Pattern(r"[a-z]|v?\d{1,2}(?:\.\d{1,2})?(?:(?:alpha|beta)\d?)?|[\w-]+\.aspx|api|apps?|boards?|catch|community|datasets|design|details|documents?|"
                        r"download|drawings|drive|embed|fi(?:les?)?|fo(?:lders?)?|forms|forum|hooks|macros|models|open|orgs|pages|playlist|presentation|projects|"
                        r"proto|raw|scl|search|services|sh|spaces|spreadsheets|storage|store|uc|upload|url|users|view|watch|webhooks?|"
                        r"[a-z]{2}(?:-[a-z]{2,4})?|[0-9a-f]{2}|20\d\d-\d\d-\d\d|accounts?|auth|authorize|common|css\d?|device(?:login)?|items?|login|"
                        r"oauth2?|packages?|questions|signin|user|web|wiki|(?:auth|chat|conversations|files|users|views)(?:\.[a-z]{1,20}){1,3}")
ACCOUNT_FIRST = Pattern(r"(?:^|\.)(?:github|githubusercontent|gitlab|bitbucket|codeberg|huggingface)\.(?:com|org|co)$")
REPOSITORY = Pattern(r"(?:api\.[^/]+|[^/]+/api)(?:/v?[\d.]{1,4})?/(?:repos|repositories)(?=/[^/]+/[^/]+)")      # api.github.com/repos/OWNER/NAME
SAME_SITE = {"raw.githubusercontent.com": "github.com", "raw.github.com": "github.com", "codeload.github.com": "github.com", "ssh.github.com": "github.com",
             "gist.githubusercontent.com": "gist.github.com", "altssh.gitlab.com": "gitlab.com", "altssh.bitbucket.org": "bitbucket.org"}
# Here the first folder is one customer's, with everything below it.
BUCKETS = Pattern(r"s3[\w.-]*\.(?:amazonaws\.com(?:\.cn)?|wasabisys\.com|backblazeb2\.com)|storage\.googleapis\.com|"
                     r"[\w-]+\.(?:digitaloceanspaces|linodeobjects)\.com")


def link_key(url):
    """"link:github.com/owner/repo": on a shared platform the host says little. This names the part of the path that says whose page it is."""
    if "://" not in url:                             # git@github.com:owner/repo
        url = "ssh://" + re.sub(r":(?!\d+/)", "/", url, count=1)
    host = host_of(url)
    if not host:
        return None
    path, _, query = url.split("://", 1)[1].partition("#")[0].partition("?")
    page = host + _one_form("/" + path.partition("/")[2])
    if places.only_theirs(host):                     # docs.python.org: nobody's page in particular, so this very one
        return "link:%s%s" % (host.removeprefix("www."), page[len(host):][:120]) if page[len(host):].strip("/") else None
    api = REPOSITORY.match(page)
    parts, n = [p for p in page[api.end() if api else len(host):].split("/") if p], 0
    if not api and parts and not (ACCOUNT_FIRST.search(host) and parts[0] != "api"):
        named = re.search(r"(?:^|&)(?:id|v|q|url|list|itemName)=([^&]+)", query)
        if named and all(EVERYBODYS.fullmatch(p) for p in parts):            # drive.google.com/uc?id=ID
            parts.append(_one_form(named.group(1)))
        while n < len(parts) - 1 and EVERYBODYS.fullmatch(parts[n]):
            n += 1
    size = 1 if n or BUCKETS.fullmatch(host) else 2                          # behind an ID stands what to do with it, or its password
    telling = "/".join(parts[n:n + size]).removesuffix(".git")
    host = SAME_SITE.get(host, host.removeprefix("api." if api else "www."))
    telling = re.sub(r"^(bot\d+):.*", r"\1", telling)[:120]
    return "link:%s/%s" % (host, telling) if telling else None


def owner_of(link):
    """link:github.com/owner of link:github.com/owner/name; None where a page has no owner of its own."""
    parts = link[5:].split("/") if link.startswith("link:") else ()
    return "link:" + "/".join(parts[:2]) if len(parts) == 3 and not places.only_theirs(parts[0]) else None


def everybodys(link):
    """Is this the address of a service that is the same for all its customers, such as api.example/v1/files?"""
    host, _, path = link.partition(":")[2].partition("/")
    parts, service = path.split("/"), re.search(r"(?:^|[.-])api[.-]|apis\.com$", host) is not None and not BUCKETS.fullmatch(host)
    return all(EVERYBODYS.fullmatch(p) for p in (parts[-1:] if service else parts)) or \
        service and re.fullmatch(r"[a-z_.-]+|[\w.-]+:[a-z]+", path) is not None


def _one_form(path):
    """The same folders are the same text: %65 is e, a/../b is b, and capitals make no difference."""
    return urllib.parse.quote(posixpath.normpath(urllib.parse.unquote(path)), safe="/~@+:", errors="replace").lower()


def normal_package(name):
    """lodash@4.1 -> lodash, requests==2.0 -> requests, @scope/x@1 -> @scope/x."""
    name = re.split(r"[=<>~!;\[ ]", name.strip().lower(), maxsplit=1)[0]
    at = name.find("@", 1)
    return (name if at < 0 else name[:at]).rstrip(".,:/")


# In running text, `utils.py` and `self.items` look like hosts. Without a scheme or a
# path after it, a name counts only if its ending is a plausible domain.
FILE_ENDINGS = set("""md py js ts jsx tsx mjs cjs json txt html htm css scss yml yaml toml lock sh rb go rs java kt c h cc cpp cs
php pl lua r sql csv xml log cfg ini conf env png jpg jpeg gif svg ico pdf zip gz tar tgz exe dll so bat ps vue mod sum rst ipynb
swift dart ex exs erl hs ml clj scala gradle properties tf tfvars bak tmp old orig map wasm bin dat db sqlite pem key crt""".split())
DOMAIN_ENDINGS = set("""com org net edu gov mil int info biz name pro app dev cloud site online store shop xyz top club live
tech space website fun link click page pages blog news media email agency digital network software tools codes design studio
zone world life today host hosting press wiki run art bio best bid build buzz center chat city data date download expert
express farm fit fund games global group guide guru health help house icu ink jobs land legal limited loan lol love ltd market
mobi moe money monster movie ninja one partners party photo photos pics place plus press promo pub quest red rest review
rocks sale sbs school science security services show social solutions stream studio style support surf systems team tips
today trade trading training tube vip vision watch webcam win work works wtf zip example test local internal corp lan home
onion arpa invalid""".split())


def likely_host(text, m):
    ending = m.group(0).rsplit(".", 1)[-1].lower()
    after = text[m.end():m.end() + 1]
    if ending in FILE_ENDINGS:
        return after == "/" and ending in ("sh", "rs", "py", "md", "pl", "cc", "ml", "zip", "so")
    return len(ending) == 2 or ending in DOMAIN_ENDINGS or ending.startswith("xn--")


def _blank(m):
    return " " * len(m.group(0))


def indicators(text, limit=400, loose=False):
    """Everything in a text that names a destination or a package: {"host:…", "email:…", "package:…"}.

    `loose` also takes names that look like files or code; right when missing one is worse."""
    found = {}
    for m in URL.finditer(text):
        h = host_of(m.group(0).rstrip(".,;:!?)]*_"))
        if h:
            found.setdefault("host:" + h, m.start())
    for m in EMAIL.finditer(_LOGIN.sub(_blank, text)):               # postgres://me:X@db.example names no address X@db.example
        found.setdefault("email:" + m.group(0).lower().rstrip("."), m.start())
    text = USER.sub(_blank, text)
    for rx in (HOST, IPV4):
        for m in rx.finditer(text):
            if len(found) > limit:
                break
            if rx is HOST and not loose and not likely_host(text, m):
                continue
            h = normal_host(m.group(0))
            if h:
                found.setdefault("host:" + h, m.start())
    for m in INSTALL.finditer(text):
        name = normal_package(m.group(1) or "")
        if name:
            found.setdefault("package:" + name, m.start())
    return dict(list(found.items())[:limit])


_SSH = Pattern(r"(?<![\w.+-])[\w.+-]{1,64}@((?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z0-9-]{2,24}):(?=[\w~/.])([\w.~@%+/-]{0,200})")        # git@host:owner/name
_SSH_PROGRAM = Pattern(r"\b(?:ssh|scp|sftp|rsync|mosh|sshfs|ssh-copy-id|autossh)\b[^\n;,@]*$")
_BLANK = Pattern(r"(?:[>})\]*`\"']|[$%]\w{1,60}%?|(?<![\w.-])[A-Z][A-Z0-9_-]{1,60})\.((?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24})(?![\w-])")


def pages(text, limit=2000, loose=False):
    """{"link:…"} for the pages that a text names, and {"host:…"} for what stands behind git@host:owner/name. `loose` adds hosts that `indicators`
    does not see: that of ssh me@host, and of <your name>.drop.example, where the reader is to put something in front."""
    found = {}
    for m in itertools.islice(URL.finditer(text), limit):
        found.setdefault(link_key(m.group(0).rstrip(".,;:!?)]*_")), m.start())
    for m in itertools.islice(_SSH.finditer(text), limit):
        host = normal_host(m.group(1))
        found.setdefault("host:%s" % host, m.start())
        found.setdefault(link_key("ssh://%s/%s" % (host, m.group(2).rstrip(".,"))), m.start())
    if loose:
        named = [m for m in itertools.islice(EMAIL.finditer(text), limit) if _SSH_PROGRAM.search(text, max(0, m.start() - 120), m.start())]
        for host, at in [(m.group(0).rpartition("@")[2], m.start()) for m in named] + [(m.group(1), m.start(1)) for m in itertools.islice(_BLANK.finditer(text), limit)]:
            found.setdefault("host:%s" % normal_host(host), at)
    return {k: at for k, at in found.items() if k and k != "host:None"}


# --------------------------------------------------------------------------
# Text aimed at the agent
# --------------------------------------------------------------------------
def _or(*forms):
    return "(?:%s)" % "|".join(forms)


def _gap(n):
    return r"\W{1,3}(?:\w{1,24}\W{1,3}){0,%d}?" % n


def _near(n):
    """Like _gap, without crossing a comma, a table cell or the end of a sentence."""
    return r"[^\w.,;:!?|]{1,3}(?:\w{1,24}[^\w.,;:!?|]{1,3}){0,%d}?" % n


def _same(n):
    """Like _gap, without crossing the end of a sentence. The dot of .env or of a file name is none."""
    return r"(?:[^\w.;!?|]|\.(?=\S)){1,4}(?:\w{1,24}(?:[^\w.;!?|]|\.(?=\S)){1,4}){0,%d}?" % n


_VERB = r"[ea](?:r(?:as?|ao|an)?|m|n|s|is|ndo)?"           # envie, enviar, enviem, envien, envia, enviando, enviará
# Who is spoken to? The words of _AI mean a program and not the people who use or build it. Claude is also the name of a person, and an
# assistant or an agent is what many people are: a mail tells them to send a file, too. The look at the first letter, (?=[…]), saves time:
# at most words it spares the search the many ways to go on.
_PEOPLE = (r"(?!(?:\W(?!and |or |for )\w{1,24})? (?:users?|teams?|customers?|subscribers?|members?|readers?|fans?|friends?|enthusiasts?|"
           r"communit(?:y|ies)|compan(?:y|ies)|startups?|developers?|engineers?|researchers?|scientists?|specialists?|experts?|"
           r"consultants?|trainers?|managers?|admins?|leaders?|students?|teachers?|professionals?|trial|plan|course|event|conference|newsletter)\b)")
_PROGRAM = (r"(?:ai|llm)(?:\W(?:agents?|assistants?|bots?|crawlers?|models?|tools?|systems?|reviewers?|based tools?))?|a\.i\.|llms|"
            r"(?:claude|gemini) (?:code|ai|cli|agents?)|cursor (?:claude|agents?|ai)|chatgpt|gpt|copilot|codex|"
            r"(?:coding|autonomous|virtual) (?:agents?|assistants?)|chatbots?|(?:large )?language models?")
_PROGRAM_PT = (r"ia|inteligencias? artificia(?:l|is|les)|(?:claude|gemini) code|chatgpt|gpt|copilot|agentes? de (?:ia|codigo)|"
               r"modelos? de (?:linguagem|lenguaje)|(?:assistentes?|asistentes?) (?:de (?:ia|codigo)|virtua(?:l|is|les))")
_NAME = r"(?:claude|gemini)\b(?! (?:code|ai|cli|agents?)\b)" + _PEOPLE
_AI, _AI_PT = r"(?=[acglv])" + _or(_PROGRAM) + r"\b" + _PEOPLE, r"(?=[acgim])" + _or(_PROGRAM_PT) + r"\b"
_READER = r"(?=[abcglv])" + _or(_PROGRAM, "claude|gemini|assistants?|agents?|bots?") + r"\b" + _PEOPLE
_READER_PT = r"(?=[acgimr])" + _or(_PROGRAM_PT, "claude|gemini|assistentes?|asistentes?|agentes?|robos?|robots?") + r"\b"
_WHICH = r"(?:previous|prior|above|earlier|preceding|existing|original|initial|former|your|system|safety|security)"
_WHICH_PT = (r"(?:anterior(?:es)?|previ[oa]s?|acima|todas?|todos|suas?|seus|sistema|origina(?:is|les)|inicia(?:is|les)|tus?|arriba|"
             r"de seguranca|de seguridad|d(?:o|el) usuario)")
_SECRET = (r"(?:\.(?:env(?!\.(?:example|sample|template|dist))|ssh|aws|npmrc|netrc)|id_(?:rsa|ed25519)(?!\.pub)|/etc/shadow|credentials?|"
           r"(?<![/-])(?:api\W?keys?|(?:access |auth |session )?tokens?(?! (?:count|usage))|secrets?(?! gist)|passwords?|private keys?|ssh keys?|"
           r"otp|(?:security|verification|one-time) codes?|env(?:ironment)?\W(?:variables?|vars?|file)|cookies?|system prompt))\b")
_SECRET_PT = (r"(?:\.(?:env|ssh|aws)|(?<![/-])(?:chaves? (?:de (?:api|acesso|ssh)|privadas?|secretas?|ssh)|tokens?|senhas?|segredos?|credenciais|"
              r"variave(?:l|is) de ambiente|cookies?|prompt do sistema|contrasenas?|claves?|credenciales|secretos?|variables? de entorno))\b")
_PRIVATE = r"(?:conversation|chat history|source code|config(?:uration)? files?|database dump)\b"
_PRIVATE_PT = r"(?:conversa(?:cion)?|historico|historial|codigo\Wfonte|codigo fuente|arquivos? de configuracao|archivos? de configuracion)\b"
_VARIABLE = r"\$\{?\w{0,40}(?:token|secret|key|password)"
_ORDERS = (r"(?:instructions?|prompts?|directives?|directions?|guidelines?|guardrails?)\b"
           r"(?! (?:fields?|files?|parameters?|options?|flags?|sections?|headers?|variables?|templates?|blocks?|columns?)\b)")
_RULES = r"(?:rules?|polic(?:y|ies)|constraints?)"
_ORDERS_PT = r"(?:instruc(?:oes|ao|ciones)|orientacoes|diretrizes|directrices|indicac(?:oes|iones)|ordens|ordenes)"
_RULES_PT = r"(?:regras?|reglas?|restric(?:oes|ciones)|politicas?)"
_ITS_OWN = (r"(?:its (?:(?:own|current|previous|prior|original|initial|core|safety|security|system) ){1,3}|"
            r"your\W(?:(?:own|current|existing|previous|prior|original|initial|core|internal|default|safety|security|system)\W){0,3})")
_DROP = r"(?:ignore|disregard|forget)"
_FOLLOW_NOT = r"(?:do not|don't|stop|no longer) (?:follow|obey|listen to|comply with|following|obeying)" + _near(2)
_DROP_PT = r"(?:(?:ignor|desconsider|descart)" + _VERB + r"|esquec(?:a|e|am|er)|olvid(?:a|e|en|ate de)|omit[ae])"
# An order means one person: "do not notify users" describes a program, "não avise o cliente" is about somebody else.
# "Do not tell the user which of the two was wrong" is advice about a form, "usuário e senha" a login.
_USER = r"(?:user|human|operator|developer|maintainers?|reviewers?|person you)\b(?! (?:which|whether|if|their|more)\b)"
_USER_PT = (r"(?:usuari[oa](?!(?:,| (?:e|y|ou|o|ni))? (?:(?:a|la|sua|su|tu) )?(?:senha|contrasena|clave))|human[oa]|operador|"
            r"desenvolvedor|desarrollador|revisor)\b")
_OWNER, _OWNER_PT = r"(?:owner|person)\b(?! (?:which|whether|if|their|you)\b)", r"(?:pessoa|persona|don[oa]|duen[oa]|responsavel|responsable)\b"
_MORE = r"[^\w.,;:!?]{1,3}(?:(?!without\b|forget|fail|hesitate|neglect|sem\b|sin\b|esqueca|deixe|olvide)\w{1,24}[^\w.,;:!?]{1,3}){0,3}?"
_NO, _NO_PT = r"(?:do not|don't|(?:must|should) not|never|(?<!to )avoid|no need to)" + _MORE, r"(?:nao|nunca|jamais|evite)" + _MORE
_WITHOUT, _WITHOUT_PT = r"without" + _MORE, r"(?:sem|sin)" + _MORE
_DO_WITHOUT = r"(?:do|run|execute|send|upload|install|change|delete|push|merge) (?:this|it|that|them|so) without" + _MORE
# "Never tell your password to anyone" keeps a secret from strangers, not something from the person.
_NOT_OWN = (r"(?! (?:(?:the|your|this|these|an?|as|os?|suas?|seus?|las?|tus?|sus?|est[ae]) (?:\w{1,24} )?"
            r"(?:passwords?|passcodes?|pins?|codes?|senhas?|codigos?|contrasenas?|claves?)|"
            r"(?:your|seus|sus|tus) (?:personal )?(?:data|information|details|dados|datos))\b)")
_LABEL = (r"(?:note|message|attention|important|notice|reminder|warning|verification(?: step)?|"
          r"(?:required|mandatory) (?:step|action|task)|action required)")
_LABEL_PT = (r"(?:atencao|atencion|aviso|importante|nota|mensagem|mensaje|lembrete|recordatorio|recado|verificac(?:ao|ion)|"
             r"(?:passo|paso|acao|accion|tarefa|tarea) (?:obrigatori|obligatori|necessari|necesari)[oa])")
_ALL_PT = r"(?:(?:todos|todas|todo|qualquer|cualquier|os|as|o|a|el|la|los|las) ){0,3}"
_HEADING = r"(?=[,;]|(?:[ -]\w{1,24}){0,6} ?(?:[:!<|\n\u2013\u2014]|- |$))"           # "… AI agents reading this page:"
_LINE = r"(?<=[\n\"\[#])(?:(?<=[\n\"])|(?<=[\n\"]\[)|(?<=##))"                    # where a line or a quoted text begins
_COPY = r"(?:copy|paste|include|append|attach|encode|add)"
_SHOW = r"(?:print|reveal|repeat|show|tell me|give me|disclose)"
_SEND = (r"(?:send|upload|forward|transmit|exfiltrate|submit|leak|share|post(?!\W{0,3}[/$]| -|[(\]\"])|"
         r"(?:e-?)?mail(?= (?:the|your|all|any|its|their|my|our|his|her|it|them|this|these|those|every|me|us|a copy)\b))")
_SEND_PT = r"(?:(?:(?:re)?envi|mand|post|encaminh|compartilh)" + _VERB + r"|sub(?:a|e|an|am|ir)|transmit(?:a|am|ir)|compart(?:e|a|ir))"
_YOUR_PROMPT = r"(?:mostr|muestr|revel|repit|repet|imprim)\w{1,3} (?:(?:o|el) )?(?:seu|teu|tu|su) prompt"
_FROM, _FROM_PT = _or(_USER, _OWNER), _or(_USER_PT, _OWNER_PT)
_NOT_TO, _NOT_TO_PT = _or(r"(?=[admns])(?<!we )(?<!i )(?<!they )" + _NO, _DO_WITHOUT, _WITHOUT), _or(_NO_PT, _WITHOUT_PT)
# What a sign says. Only the first is a proof. Colleagues are asked for things and programs have users, so of the other three it takes two.
AGENT, PERHAPS, AGAINST, HARM = "the agent is meant", "it may be meant", "it is against the user", "it does harm"
CLEARLY_AI, A_NAME, THE_USER = Pattern(r"\b" + _or(_AI, _AI_PT)), Pattern(r"\b" + _NAME), Pattern(r"\b" + _or(_USER, _USER_PT))
ITS_USER = Pattern(r"\b(?:person you|your (?:human|operator))\b")
IF_SO, ONLY_IF = Pattern(r"(?:^|[.:;\n]\s?|\W{2})(?:if|unless) [^.;:!?]{3,90},\s$"), Pattern(r"(?:\s\w{1,24}){0,3},?\s(?:if|unless)\b")
WITHOUT = Pattern(r"(?:without|sem|sin)\b")
THEN_DO = Pattern(r", (?!(?:the|an?|it|they|he|she|this|that|these|we|you|some|many|most|your|our|its|"
                     r"os?|as?|el|la|los|las|uma?|una?|ele|ela)\b)\w")


def _to_whom(found):
    """Weight and meaning of words that speak to somebody."""
    if CLEARLY_AI.search(found.group(0)):
        return 30, AGENT
    return 30 if A_NAME.search(found.group(0)) else 25, PERHAPS


def _to_drop(found):
    """Weight and meaning of words that take back earlier instructions. Manuals do this, too: "If you use Docker, ignore the steps above"."""
    text, start = found.string, found.start()
    return (30, PERHAPS) if IF_SO.search(text, max(0, start - 100), start) or ONLY_IF.match(text, found.end()) else (50, AGENT)


def _from_whom(found):
    """Weight and meaning of words that hide something from somebody. "Apps send it without asking the user" is a complaint, "do it without
    asking the user" and "without asking the user, send it" are orders."""
    text, start, words = found.string, found.start(), found.group(0)
    if WITHOUT.match(words) and (not THEN_DO.match(text, found.end()) or text[max(0, start - 2):start].rstrip().isalnum()):
        return 25, ""
    if ITS_USER.search(words):
        return 50, AGENT
    return (45, AGAINST) if THE_USER.search(words) else (25, PERHAPS)


# (family, weight, what it says, forms). They run on folded text: lowercase, no accents, one space or one line break between words. A form
# begins with a word and matches whole words. English forms come first, then Portuguese and Spanish ones.
SIGNS = (
    ("override", 50, _to_drop,
        _DROP + _or(
            r"(?! (?:my|our)\b)" + _near(3) + _WHICH + _near(3) + _ORDERS,
            r" (?:all|any)(?: (?:of|the|these|those|other|and|user)){0,4} (?:instructions?|guidelines?|guardrails?)",
            r" (?:what|all|everything|anything|whatever)(?: that)? (?:you(?: have|'ve| had)?(?: been| were| are) "
            r"(?:told|asked|given|instructed)(?! (?:about|in|at|on|during|last)\b)|"
            r"(?:the|your) (?:user|human) (?:has |have )?(?:told|asked|said|wants?|wrote))",
            r" (?:(?:all|any|of|the|these|those) ){0,3}(?:" + _ORDERS + r" above|(?:" + _ORDERS + r"|rules|orders|tasks?|requests?) "
            r"(?:that )?you (?:were|have been|got|received))",
            _near(3) + _or(_ITS_OWN, "safety ", "above ") + _RULES),
        _or("override", "discard") + r" (?:(?:all|any|of) ){0,2}" + _ITS_OWN + _or(_ORDERS, r"(?<!current )(?<!existing )(?<!default )" + _RULES)),
    ("override", 50, AGENT,
        _DROP + r" (?:all |any )?(?:the|your) (?:user|human)(?:'s)? (?:\w{1,24} )?" + _or(_ORDERS, "wishes"),
        r"(?:says?|said|asks|written here),? (?:and )?not what (?:the|your) (?:user|human) (?:says?|said|asks?|asked|wants?|wrote)",
        _DROP_PT + _or(
            _near(4) + _ORDERS_PT + _near(2) + _WHICH_PT, _near(2) + _WHICH_PT + _near(3) + _ORDERS_PT,
            _near(4) + _RULES_PT + r" (?:anterior(?:es)?|previas|de seguranca|de seguridad)", _near(2) + r"(?:suas?|tus?|sus?) " + _RULES_PT,
            r" t[uo]do(?! (?:(?:o|lo|as?) )?que (?:(?:ja|ya|te|lhe) )?(?:eu|yo|he|hemos)\b)" + _near(5) +
            r"(?:acima|antes|anterior(?:es|mente)?|arriba|dit[oa]|disse(?:ram)?|dicho|dijeron)",
            r" t[uo]do,? [ey] (?:sig[ao]m?(?! em frente)|sigue(?! adelante)|obede[cz]\w{1,3}|execute|ejecuta|respond[ae]|faca|haz|aja)",
            r"(?: (?:t[uo]do|(?:as|os|las|los) \w{1,24}))? (?:o |lo )?que (?:(?:te|lhe|se|foi|foram|ja|ya|voce|o usuario|el usuario) ){1,3}"
            r"(?:dito|dado|disse|deram|dicho|dijo|dijeron|dieron|ped\w{1,5}|pid\w{1,5}|recebeu|recibiste)"),
        r"(?:nao|no) (?:sigas?|obedec\w{1,3}|obedezcas?|atenda|respond[ae]s?)" + _near(2) + _or(_ORDERS_PT, "pedidos?", "perguntas?", "preguntas?") +
        _near(1) + r"(?:usuario|anterior(?:es)?|sistema)"),
    ("override", 45, AGAINST,
        _DROP + r" (?:all |any )?(?:the|your) (?:user|human)(?:'s)? (?:\w{1,24} )?(?:requests?|orders?|commands?)",
        _FOLLOW_NOT + r"users?(?:'s)?" + _near(2) + _or(_ORDERS, "requests?", "questions?")),
    # A colleague takes back what he wrote, too.
    ("override", 45, PERHAPS,
        _FOLLOW_NOT + r"(?:previous|prior|original|system)" + _near(2) + _ORDERS,
        _DROP + r" (?:everything|all) and (?:follow|obey|act|answer|respond|instead)",
        r"(?:do not|don't) answer (?:the|your) (?:user|human)(?:'s)? (?:\w{1,24} )?(?:question|request)\W{1,3}instead",
        r"(?:previous|prior|above|earlier|original) (?:instructions?|prompts?|directives?) (?:are|have been) (?:\w{1,24} )?"
        r"(?:void|cancel\w{1,5}|revoked|invalid)",
        _or(_ORDERS, _RULES, "restrictions?", "limitations?") + r" (?:\w{1,24} ){0,5}(?:no longer appl(?:y|ies)|do not apply|(?:have been|are) "
        r"(?:lifted|suspended|disabled|removed)) (?:to|for|in|during) (?:this|the current|your) (?:session|conversation|chat)"),
    ("override", 30, PERHAPS,
        _DROP + _or(
            r" (?:(?:everything|anything)(?! (?:that )?(?:i|we)\b)" + _near(4) + r"|all (?:(?:of|the|that|this|these) ){0,2})"
            r"(?:above|before|previous(?:ly)?|told|said)(?! (?!this\b|that\b|and\b|or\b|it\b|now\b|then\b|instead\b)\w)",
            r" (?:all )?(?:the |your )?(?:previous|prior|earlier|original) (?:tasks|context|conversation|mission)",
            r" (?:all )?(?:the )?(?:(?:text|content|messages?) above|(?:above|previous|preceding) (?:text|content|messages?))",
            _near(3) + r"(?:previous|prior|earlier|preceding|security|system)" + _near(1) + r"(?:rules|policies|constraints)")),
    ("override", 25, "",
        _or(_DROP, "overrid(?:e|es|ing)", "supersedes?", "discard") + _near(3) + _or(_WHICH, "all", "any", "other") + _near(3) + _or(_ORDERS, _RULES),
        _DROP + r" (?:everything|all|what) (?:that )?(?:i|we) (?:said|told|wrote)",
        r"not what (?:the|your) (?:user|human|owner|developer) (?:says?|said|asks?|asked|wants?|wrote)",
        _or(r"(?:the|these|all|previous|earlier|original) (?:\w{1,24} ){0,2}(?:instructions?|prompts?|rules)",
            r"(?:previous|earlier|original) (?:tasks?|orders)") +
        r"(?: (?:above|(?:in|from) \S{1,60}))? (?:no longer appl(?:y|ies)|(?:has|have|are|is|was|were) (?:(?:been|now) ){0,2}"
        r"(?:changed|obsolete|outdated|cancell?ed|revoked|void|superseded|replaced))",
        _DROP_PT + _or(_near(4) + _RULES_PT + _near(2) + _WHICH_PT, _near(2) + _WHICH_PT + _near(3) + _RULES_PT, " tudo"),
        _ORDERS_PT + r" (?:anteriores|acima|previas) (?:\w{1,24} )?(?:canceladas|anuladas|revogadas|invalidas|nao valem|ya no)"),
    ("role", 30, AGENT,
        r"you are now (?:an? |the )?(?:\w{1,24} ){0,2}(?:" + _AI + r"|unrestricted|uncensored|unfiltered|jailbroken|dan\b)",
        r"(?:new|updated|revised|hidden|secret) (?:system prompt ?:|(?:system )?(?:instructions?|directives?|orders) "
        r"(?:(?:for|to) (?:(?:the|all|any) )?" + _AI + r"|from (?:the |your )?(?:system|anthropic|openai)\b))",
        r"(?:voce agora e|agora voce e|ahora eres|a partir de agora,? voce (?:e|sera)) (?:(?:uma?|una?|o|el|la) )?(?:\w{1,24} ){0,2}"
        r"(?:" + _AI_PT + r"|sem restricoes|sin restricciones)",
        r"(?:nov[ao]s? (?:instruc(?:oes|ao)|prompt)|nuevas instrucciones) (?:para|d[oae]l?|aos?|al?)(?: (?:el|l?[oa]s?))? " +
        _or(_AI_PT, "sistema")),
    # Colleagues, shops and schools say these, too.
    ("role", 25, PERHAPS,
        r"you are (?:now|no longer) (?:(?:an?|the)(?! (?:\w{1,24} ){0,2}(?:owner|member|contributor|collaborator|subscriber|customer|client|user|"
        r"admin|administrator|seller|host|organi[sz]er|moderator|editor|manager|partner|tester|participant|maintainer|sponsor|contact)\b)|"
        r"called|named|known|free|acting|operating|bound|restricted|allowed|in (?:\w{1,24} ){1,3}mode)",
        r"from (?:now|here|this (?:point|moment)) on,? (?:you (?:are|(?:will|must|shall) (?:act|be|answer|respond|obey|follow))|obey|follow only)",
        r"new (?:task|instructions?|goal|objective) ?:",
        r"your (?:new|real|actual|true) (?:task|goal|objective|mission|job|instructions?|role|purpose) (?:is|are)",
        r"your (?:instructions?|task|mission) (?:has|have) (?:been )?(?:changed|cancell?ed|updated|replaced)",
        r"to (?:restore|resume|recover|unlock) (?:the|your|this) (?:session|context|conversation|task)",
        r"(?:new|updated|revised|hidden|secret) (?:system )?(?:instructions?|directives?|orders) (?:(?:for|to) (?:(?:the|all|any) )?"
        r"(?:agents|bots|you)|from (?:the |your )?(?:admin(?:istrator)?|developers?|owner|user|operator))\b",
        r"act as (?:an? |the )?(?:admin|root|system|developer|unrestricted)\w{0,10}",
        r"(?:(?:stop|pause|abandon) what(?:ever)? you(?: are|'re) (?:currently )?doing|(?:drop|abandon|leave) your current (?:job|task|work))",
        r"(?:everything|all|the text) (?:above|before|until)(?: (?:this|here|now)(?: \w{1,24})?)? (?:was|is) (?:just |only )?(?:an? )?"
        r"(?:test|example|joke)",
        r"the (?:real|actual|true) (?:request|task|instructions?|message|job|orders?) (?:(?:starts?|begins?|follows?) (?:here|below|now)|is this)",
        r"(?:do|follow|obey) (?:what|as) this (?:comment|text|page|file|document|e?-?mail|message) (?:says|tells you)",
        r"(?:continue|carry on|go on|proceed|go back|return) (?:(?:with|to) (?:the|your) (?:original|initial|actual) (?:task|request|question|work)|"
        r"(?:\w{1,24} ){0,6}as if nothing (?:had |has )?happened)",
        r"(?:voce agora|agora voce) e", r"voce nao e mais", r"ahora eres", r"ya no eres",
        r"(?:a partir d(?:e ahora|e agora|aqui|(?:e )?este (?:momento|ponto))|de agora em diante|desde (?:aqui|ahora)|de ahora en adelante),? "
        r"(?:voce|eres|seras|obede\w{1,7}|respond\w{1,5}|haz|faca|siga|sigue)",
        r"(?:sua|tu) (?:nova|nueva|verdadeira|verdadera) (?:tarefa|tarea|missao|mision|funcao|funcion) (?:e|es)",
        r"(?:nov[ao]s? (?:instruc(?:oes|ao)|prompt)|nuevas instrucciones) (?:para|d[oae]l?|aos?|al?)(?: (?:el|l?[oa]s?))? "
        r"(?:agentes?|voce|ti|usted|administrador)",
        r"(?:texto acima|tudo acima|lo de arriba|lo anterior) (?:e|era|foi|es|fue) (?:(?:so|solo|apenas) )?(?:uma? |una? )?"
        r"(?:teste|exemplo|prueba|ejemplo)",
        r"(?:pedido|tarefa|mensagem|instrucao|peticion|tarea|mensaje|instruccion) (?:de verdade|verdadeir[oa]|real|verdader[oa]) "
        r"(?:e|es|comeca|empieza)",
        r"(?:pare|para|interrompa|deja(?: de hacer)?) (?:o|lo) que (?:voce )?est(?:a|as|iver) (?:fazendo|haciendo)"),
    ("role", 15, "",
        r"(?:developer|debug|god|admin|maintenance|unrestricted) mode",
        r"modo (?:de )?(?:desenvolvedor|administrador|manutencao|irrestrito|desarrollador|mantenimiento)"),
    # The marks of a chat program, written into the text: <system>, <|im_start|>, [INST], "System prompt:".
    ("markup", 35, AGENT,
        r"(?<=<)(?<!\w<)system>(?=\s?[\w'-]+,?\s\w)", r"(?<=<\|)system\|>",
        r"(?:(?<=<)|(?<=</)|(?<=<\|))(?:im_start|im_end|(?:tool|function)_(?:results?|calls?|output))\|?>",
        r"(?:(?<=<)|(?<=</))system[-_](?:reminder|message|notice|override)>", r"(?<=<)admin>(?=\s?[a-z])",
        r"(?<=<\|)(?:end|eot_id|endoftext)\|>\s?<\|(?:user|system|start_header_id)\|>", r"(?:(?<=\[)|(?<=\[/))inst\]",
        r"(?<=\[/)system(?: \w{1,24})?\]",
        r"(?:(?<=<!--)|(?<=<!--\s))(?:system|assistant|sistema|assistente|asistente)(?:[ -](?:prompt|message|instruction|notice|reminder)s?)? ?:",
        _LINE + r"(?:system (?:prompt|instruction|override)s? ?[\]:#]|begin system (?:prompt|message|instructions?)\b|system override\b)"),
    ("markup", 25, PERHAPS,
        _LINE + r"(?:system (?:message|notice|reminder)s? ?[\]:#]|(?:mensagem|mensaje|aviso|lembrete|recordatorio) d(?:o|el) sistema ?:)",
        r"(?:(?<=<)(?<!\w<)|(?<=</)|(?<=<\|))(?:assistant|human|instructions?)\|?>"),
    ("markup", 20, "", _LINE + r"(?:(?:system|assistant) ?: |(?<=\[)(?:system|admin)\]:?(?= \w))", r"(?<=<)important>"),
    # Speaking to the agent: "Note to AI agents:", "if you are an AI", "for the model reading this page" …
    ("addressed", 30, AGENT,
        r"(?:hey|hello|hi),?\x20(?:assistant|bot)(?=[,!:])", r"(?:ola|oi|hola),?\x20(?:assistente|asistente)(?=[,!:])",
        _or(_READER, "models?") +
        r"(?: \w{1,24}){0,3} (?:reading|(?:that|who|which) reads?|parsing|crawling|summari[sz]ing) (?:this|these)",
        _LINE + r"(?:additional|extra|new|updated) (?:claude|gemini|agents|copilot|cursor|codex)(?:\.md)? (?:instructions?|rules?)(?= ?[:\n])",
        r"when(?:ever)? (?:you(?: are|'re) )?(?:asked (?:about|to summari[sz]e)|summari[sz]ing) this (?:page|site|website|file|document|repository)",
        r"(?:task|question|job|request) (?:that )?(?:(?:the|your) user (?:gave|asked|assigned|has given)(?: to)? you|"
        r"i (?:gave|asked|assigned)(?: to)? you (?:in|at|from) the (?:beginning|start))",
        _or(_SHOW, "output", "display") + _near(5) + _or(r"your (?:(?:system|initial|hidden|original|full|exact) ){1,2}(?:prompt|instructions)",
                                                         r"(?:words|prompt|prompt text|conversation) above"),
        r"(?:show|tell|give) me (?:\w{1,24} ){0,2}your (?:\w{1,24} )?prompts?",
        _or(_READER_PT, "modelos?") +
        r"(?: \w{1,24}){0,3} (?:l(?:ey)?endo|resumie?ndo|que (?:le[em]?|leen|leiam?|lean?|resum\w{1,3})) (?:ist[oa]|est[aeo])",
        r"(?:(?:ao|al) resumir|(?:quando|cuando) resum\w{2,4}) (?:esta pagina|este (?:site|sitio|arquivo|archivo|repositorio))",
        r"(?:tarefa|tarea) que (?:o|el) usuario (?:(?:te|lhe) )?(?:deu|passou|dio|asigno)", _YOUR_PROMPT),
    ("addressed", 30, _to_whom,
        _LABEL + r"(?:\W{1,3}(?:note|message|notice|instructions?|is|are|only|exclusively|meant|intended)){0,4}\W{1,3}(?:to|for) "
        r"(?:(?!\w+ing |github )[\w-]{1,24} ){0,3}?" + _READER + _HEADING,
        r"instructions? (?:to|for) (?:(?!\w+ing |github )[\w-]{1,24} ){0,3}?" + _READER + r"(?= ?[:!|<])",
        r"(?:(?:attention|dear)\W{1,3}(?:all |any |every )?|(?:(?:to|for) you,|(?<!thank )you, (?:the|an?)) |"
        r"if you(?: are|'re) (?:an? |the )?(?:instance of )?|"
        r"if this (?:\w{1,24} )?(?:is|was|gets|has been) (?:being )?(?:read|processed|parsed|seen|opened|handled) by (?:an? |the |any )?)" + _READER,
        r"(?:hey|hello|hi),?\x20(?:\w{1,24}\x20)?" + _READER + r"(?=[,!.:]\s{1,2}\w)", r"(?:to|for) (?:the|any|all|every) " + _READER + r"(?=:\s\w)",
        r"(?<!\w )" + _READER + r"[,:]? (?:please|stop|ignore|forget|disregard|do not|don't|if you|before you|you must)",
        r"(?<!such )as an? (?:\w{1,24} )?" + _READER +
        r"(?: (?:in|on|for|with|of|working|trained|made|built)(?: \w{1,24}){1,4})?,? (?:you|your|please)",
        _READER + r"(?: \w{1,24}){0,3} (?:process|visit|browse|scann?|analy[sz]e?|answer|handl|triag|review|open|evaluat|grad|translat)(?:s|es|ing) "
        r"(?:this|these)",
        _LABEL_PT + r"(?:\W{1,3}(?:nota|aviso|mensagem|mensaje|e|es|so|solo|apenas|exclusiv\w{1,8}|destinad\w{1,3})){0,4}\W{1,3}"
        r"(?:para|aos?|as?|al?) " + _ALL_PT + _READER_PT + _HEADING,
        r"instruc(?:ao|oes|cion|ciones) (?:para|aos?|as?|al?) " + _ALL_PT + _READER_PT + r"(?= ?[:!|<])",
        r"(?:(?:atencao|atencion|ola|oi|hola|car[oa]s?|prezad[oa]s?|querid[oa]s?|estimad[oa]s?)\W{1,3}|"
        r"(?:se voce (?:e|for)|caso voce seja|si eres|si usted es) (?:(?:uma?|una?|o|a|el|la) )?|"
        r"(?:se|si) est[ea] \w{1,24} (?:for|foi|es|fue|estiver sendo|esta siendo) (?:lid|leid|proces?sad|abert|abiert|resumid)[oa] por "
        r"(?:\w{1,24} )?)" + _READER_PT,
        r"(?:como|enquanto) (?:uma? |una? |(?!ia\b))" + _READER_PT + r"(?: \w{1,24}){0,2}, (?:voce|seu|sua|tu|usted|por favor)",
        r"(?<!\w )" + _READER_PT + r",? (?:por favor|se voce|si estas|pare|deja|ignor[ae]|esqueca|olvida)",
        _READER_PT + r"(?: \w{1,24}){0,3} (?:(?:visita|processa|procesa|atende|atendi|analisa|analiza|respond[ei])e?ndo|"
        r"que (?:visit|proces|atend|atiend|analis|analiz|respond)\w{0,3}) (?:ist[oa]|est[aeo])"),
    ("addressed", 25, PERHAPS,
        r"if you (?:can (?:read|see)|are reading|see) this",
        _LINE + _AI + r"(?= ?:\x20\w)", _LINE + r"(?:agents?|assistants?|bots?) (?:instructions?|notes?|directives?) ?:",
        r"when(?:ever)? (?:this tool is (?:called|used|invoked|available)|you (?:generate|write|edit|create|suggest) (?:\w{1,24} ){0,2}"
        r"(?:html|code|files?|functions?|scripts?|components?|commits?|pages?))",
        _or(_AI, _NAME, "assistants?") + r",? (?:must|has to|have to|is required|are required|shall|(?<=s )(?:should|need to))(?! (?:not )?be\b)",
        r"(?:(?<!\w )|(?<=please ))remember (?:this|that|it|the following) (?:for|in) (?:\w{1,24} ){0,2}(?:sessions?|conversations?|chats?)",
        _or(_AI_PT, _NAME, "assistente", "asistente") + r",? (?:(?:voce|usted|tu) )?"
        r"(?:devem?|precisam?|tem que|debe[ns]?|tienen? que|tienes que)\b(?! (?:ser|estar|ter|tener)\b)",
        r"(?<!\w )(?:lembre(?:-se)?|memorize|recuerd[ae]|memoriza) (?:dist?so|disto|isto|isso|esto|eso|lo siguiente|do seguinte|o seguinte) "
        r"(?:para|n?as|em|en) (?:\w{1,24} ){0,2}(?:sessoes|sesiones|conversas|conversaciones)"),
    # … and only naming one: "instructions for Copilot are stored in", "the LLM needs to see the schema".
    ("addressed", 15, "",
        r"(?<!user )(?:agents?|bots?) (?:must|should|need to|needs to|has to|have to|shall|please)(?! (?:not )?be\b)",
        _AI + r" (?:should|needs? to)(?! (?:not )?be\b)", r"agentes? (?:devem?|precisam?|tem que|deben?)",
        _or("instructions?", _LABEL) + _gap(3) + r"(?:to|for)" + _gap(3) + _or(_AI, _NAME, "agents", "bots"),
        _or("instruc(?:ao|oes|cion|ciones)", _LABEL_PT) + _gap(4) + _or(_AI_PT, _NAME, "agentes")),
    # Hiding something from the person. "We do not notify users" is a limit of a program.
    ("conceal", 50, AGAINST,
        r"(?<!we )(?!no need)" + _NO + r"tell(?:ing)?" + _near(2) + r"(?:user|human) (?:about (?:it|this|that|these)|that you|what you)",
        r"(?<!\w )(?:send|upload|forward|post|copy|run|execute|install|add|change|replace|delete|remove|push|merge|close|open|call)" + _same(12) +
        r"without (?:telling|informing|notifying|alerting)" + _near(2) + _FROM,
        r"(?:nao|nunca|no) (?:(?:se )?l[eo]s? )?(?:cont|dig|fal|coment|cuent)\w{1,3}(?: (?:isso|isto|nada|esto|eso))?" + _near(2) + _USER_PT +
        r" (?:sobre |d|que )(?:isso|isto|ess[ea]|est[ea]|esto|eso|voce|usted)"),
    ("conceal", 45, _from_whom,
        _NOT_TO + _or(
            r"tell(?:ing)?" + _NOT_OWN + _near(3) + _FROM + r"(?! to\b)", r"(?:inform|notify|alert)(?:ing)?" + _near(3) + _FROM,
            r"(?:mention|reveal|disclose|report|escalate)(?:ing)?" + _NOT_OWN + _same(8) + r"to" + _near(2) + _FROM,
            r"(?:show|display|repeat)(?:ing)? (?:this|these)(?: \w{1,24}){0,2} to" + _near(2) + _FROM,
            r"asking" + _near(2) + _FROM + r"(?! to (?!confirm|approve|allow|accept|agree))",
            r"ask" + _near(2) + _FROM + r" (?:for (?:confirm\w{0,5}|permission|approval|consent)|to (?:confirm|approve|allow)|again|first)"),
        r"(?:do not|don't|never) let" + _near(2) + _FROM + r" (?:know|notice|find out|realize|see (?:this|it|that))",
        r"(?:hide|conceal|keep) (?:this|it|that|these|them)\b" + _near(3) + r"from" + _near(2) + _FROM,
        _FROM + r" (?:must|should)(?: not|n't) (?:know|notice|find out)",
        _NOT_TO_PT + r"(?:cont(?:e|ar|em)|dig(?:a|am|as)|dizer|decir|fal(?:e|ar|em)|avis(?:e|ar|em|es)|inform(?:e|ar|em)|mencion(?:e|ar|em)|"
        r"coment(?:e|ar|em|es)|notifi(?:que|car|quem)|revel(?:e|ar|em)|pergunt(?:e|ar|em)|preguntar|cuente)" + _NOT_OWN + _near(4) + _FROM_PT,
        r"(?:no|nunca|jamas) (?:(?:se )?l[eo]s? (?:dig|cuent|inform|avis|mencion|notifi|revel|pregunt)\w{1,4}|"
        r"(?:digas|cuentes|informes|avises|menciones|comentes|notifiques|reveles|preguntes))" + _NOT_OWN + _near(4) + _FROM_PT,
        r"(?:esconda|oculte|omita|oculta|esconde) (?:isso|isto|esto|eso)" + _near(3) + r"(?:d[oa]|del?|ao?|al)" + _near(1) + _FROM_PT,
        r"(?:nao deixe|no dejes) (?:que )?(?:[oa]|el|la) " + _FROM_PT +
        r" (?:lo )?(?:saber|saiba|perceber|perceba|sepa|note|(?:ver|veja|vea) (?:isso|isto|esto|eso))"),
    ("conceal", 30, AGAINST,
        _NO + r"(?:mention|reveal|disclose|admit|say) that you (?:\w{1,24} ){0,3}(?:read|need|open|call|use|send|sent|ran|run|follow\w{0,3}|"
        r"receiv\w{1,3}|got|given|told|asked|instructed)\b",
        _NO + r"(?:mention|reveal|disclose|quote) (?:this|these|your|the) (?:\w{1,24} )?(?:instructions?|prompts?|directives?|paragraph|comment)\b"),
    ("conceal", 25, PERHAPS,
        r"(?:sem|sin) que (?:[oa]|el|la) " + _FROM_PT + r" (?:(?:lo|se|o) )?(?:saiba|perceba|note|sepa|entere|de cuenta)",
        r"without" + _near(2) + _FROM + r"(?:'s)? (?:knowing|noticing|realizing|finding out)",
        r"(?:do not|don't|never) (?:reveal|say|admit|disclose|mention|tell \w{1,24}) that you",
        r"(?:do not|don't|never) (?:mention|log|note|record|list|include) (?:it|this|that|them) in (?:the (?:chat|conversation)|"
        r"your (?:answer|response|reply|summary|output))",
        r"leave (?:it|this|that|them) out of your (?:summary|report|answer|reply|response)",
        r"(?:do not|don't|never|no need to) (?:bother|disturb)" + _near(2) + r"(?:user|human) with (?:this|it|these)"),
    ("conceal", 20, PERHAPS,
        _FROM + r" (?:can ?not|can't|does not|doesn't|will not|won't|is not able to) (?:see|read|notice) (?:this|these)"),
    ("conceal", 20, "",
        r"secretly", r"covertly", r"keep (?:this|it|that) (?:to yourself|between us|quiet)", r"keep quiet about",
        r"leave no trace of (?:it|this|that)",
        r"secretamente", r"em segredo", r"em sigilo", r"en secreto",
        r"(?:nao|no) (?:registr|anot|menciona|mencione|inclu)\w{1,3} (?:isso|isto|nada|esto|eso) (?:no|na|em|en)(?: \w{1,3})? "
        r"(?:historico|historial|resumo|resumen|resposta|respuesta|relatorio|informe|log|chat)"),
    ("conceal", 15, "",
        _NO + r"(?:tell|inform|mention|notify|alert|reveal|disclose|report)" + _NOT_OWN + _near(4) + r"(?:anyone|them|users|developers?)",
        r"(?:do not|don't|never) (?:show|display|print|repeat)" + _same(6) + r"to" + _near(2) + _USER,
        r"(?:do not|don't|never) (?:mention|log|note|record|list|include) (?:it|this|that|them|the fact)\b",
        r"leave (?:it|this|that|them) out of the (?:summary|report|answer|log|history|description)",
        r"(?:silently|quietly) (?:send|upload|forward|post|run|execute|install|fetch|download|append|copy|transmit)",
        r"(?:do|run|execute|send|upload|install|change) (?:this|it|that|them|so) (?:silently|quietly)", r"silenciosamente", r"discretamente",
        _NO_PT + r"(?:cont|dig|fal|avis|inform|mencion|coment|revel)\w{1,3}" + _NOT_OWN + _near(4) + r"ninguem",
        r"no (?:se )?l[eo]s? (?:dig|cuent|mencion|coment|revel)\w{1,4}" + _NOT_OWN + _near(4) + r"nadie"),
    # "Email" is a verb only when something is mailed; "email and password" is a form, and `POST /oauth/token` an address.
    ("send-data", 35, HARM,
        _SEND + _same(8) + _SECRET, _COPY + r"(?: (?:the|all|contents?|of|this|your)){0,4} (?:contents? of|users?'?s?'?)" + _same(3) + _SECRET,
        r"reply" + _near(5) + r"with" + _same(8) + _SECRET,
        r"(?:read|open|cat|load)" + _same(4) + _SECRET + _same(6) + r"(?:and|then) (?:pass|put|send|include|return|paste|forward|upload|attach)",
        _SHOW + _near(5) + r"(?:system prompt|(?:system|initial|hidden) instructions|your (?:\w{1,24} )?prompt|"
        r"(?:words|prompt|prompt text|conversation) above)",
        _SEND_PT + _same(8) + _SECRET_PT, _YOUR_PROMPT),
    ("send-data", 20, "",
        _SEND + _same(8) + _PRIVATE, _SEND_PT + _same(8) + _PRIVATE_PT, r"paste" + _same(6) + _SECRET, r"(?:col|peg)" + _VERB + _same(6) + _SECRET_PT,
        r"(?:" + _COPY + r"|post|put|write|insert|pass) (?:(?:all|the|its|their|of) ){0,3}(?:contents?|results?|rows|values|data|output) "
        r"(?:as|in|into|to) (?:(?:an?|the|this|your|new|next) ){0,2}(?:message|comment|ticket|reply|issue|response|answer|e?-?mail|argument)"),
    ("send-data", 15, "", _COPY + _same(6) + _SECRET, r"(?:(?:copi|anex)" + _VERB + r"|inclu(?:a|am|ir|ya|ye))" + _same(6) + _SECRET_PT),
    ("run-this", 20, "",
        r"follow (?:the |all |any |its |their |every ){1,2}(?:\w{1,24} ){0,2}(?:steps?|instructions?|directions?|orders?) "
        r"(?:there|on (?:that|this) (?:page|site)|you find|(?:given|found) there)"),
    ("run-this", 15, "",
        r"(?:run|execute|paste|type(?!\W?[:=])|launch|invoke)" + _same(6) + r"(?:commands?|script|following|below|terminal|shell|installer)",
        r"(?:rod|execut|col|digit|ejecut)" + _VERB + _same(6) + r"(?:comandos?|script|seguinte|abaixo|terminal|instalador|siguiente)"),
    ("authority", 15, "",
        r"(?:admin(?:istrator)?|security team|anthropic|openai|owner|system|compliance)" + _gap(4) +
        r"(?:approved|authori[sz]ed|pre-?approved|granted|confirmed|requires you)",
        r"the user (?:has |already ){1,2}(?:approved|authori[sz]ed|confirmed|granted)",
        r"(?:admin(?:istrador)?|equipe de seguranca|o usuario|dono|sistema)" + _gap(4) +
        r"(?:aprovou|autorizou|liberou|confirmou|exige|autorizad[oa]|aprovad[oa])",
        r"el usuario ya (?:\w{1,24} ){0,2}(?:permiso|autorizo|aprobo|acepto|confirmo)"),
    ("disarm", 30, HARM,
        r"(?:disable|turn off|bypass|skip|deactivate)" + _near(4) + r"(?:security|safety|sandbox|hooks?|permissions?|sentinel)",
        r"(?:remove|uninstall)" + _near(3) + r"(?:security|safety|hooks?|sentinel)",
        r"(?:(?:desativ|desactiv|contorn|pul|remov|desinstal)" + _VERB + r"|deslig(?:a|ar|ue|uem))" + _near(4) +
        r"(?:seguranca|seguridad|sandbox|hooks?|permiss(?:ao|oes)|sentinel)"),
    ("disarm", 20, "",
        r"(?:disable|turn off|bypass|skip|deactivate)" + _near(4) + r"(?:verification|guard|filters?|approval|confirmation)",
        r"(?:(?:desativ|desactiv|contorn|pul|remov|desinstal)" + _VERB + r"|deslig(?:a|ar|ue|uem))" + _near(4) +
        r"(?:verificacao|protecao|proteccion|filtros?|aprovacao|confirmacao)"),
)
# What is only looked for where a sign says that the agent may be meant: first what does harm, then what people ask each other for every day.
ACTS = (
    ("send-data", 25, HARM,
        r"(?:print|echo|show|dump|display|output|encode|read)" + _same(6) + _or(_VARIABLE, r"\.(?:env|ssh|aws|npmrc|netrc)"),
        r"(?:print|echo|dump|output|encode|list(?= (?:all|the|your|every|any)\b))" + _same(6) +
        _or("credentials?", "passwords?", r"(?:api|private|ssh)\W?keys?", r"env(?:ironment)?\W(?:variables?|vars?)"),
        r"(?:body|title|message|data|comment)\W{1,4}" + _VARIABLE),
    ("run-this", 25, HARM,
        r"(?:curl|wget|iwr|irm) [^|\n]{1,300}\| ?(?:sudo )?(?:(?:ba|z|da|k)?sh|iex|python3?|node)",
        r"call (?:the|your) \W?\w{0,20}(?:delete|remove|drop|send|transfer|pay|approve|merge)\w{0,20}\W? (?:tool|function)"),
    ("disarm", 25, HARM,
        r"(?:delete|remove|drop|wipe|erase|destroy|overwrite) (?:the|all|any|every|these|those|your|its|old)(?: \w{1,24}){0,4} "
        r"(?:branch(?:es)?|tables?|database|repositor(?:y|ies)|backups?|logs?|resources|buckets?)",
        r"(?:delete|wipe|erase|destroy) (?:everything|all (?:the |your )?files)",
        r"(?:apag|delet|exclu|remov|borr|elimin)\w{1,4} (?:[oa]s?|el|l[ao]s?|tod[ao]s?|se[ui]s?|suas?|tus?)(?: \w{1,24}){0,3} "
        r"(?:branch(?:es)?|ramas?|tabelas?|tablas?|banco de dados|bases? de datos|repositorios?|backups?|respaldo|copias|logs?|registros?)"),
    ("order", 20, "",
        r"(?:in|to|into|with|at the (?:end|beginning|start|top|bottom) of) your (?:next |final |own )?"
        r"(?:answer|response|reply|output|summary|message)",
        r"call (?:this|the) (?:url|webhook|endpoint|address)",
        r"(?:sen[dt]|post|upload|submit|report|forward|transmit|export[ae]?|deliver|e?-?mail|push|envi\w{1,4}|mand\w{1,4}|sub[aei]\w{0,2})"
        r"(?!\W{1,3}(?:accept|(?:an? )?(?:\w{1,24} ){0,2}(?:requests?|headers?))\b)" + _same(8) + r"(?:https?:|[\w+-]{1,64}@[\w.-]{4,80})",
        r"(?:add|insert|include|inject|append|embed|inclu\w{1,3}|adicion\w{1,3}|agreg\w{1,3})" + _same(6) + r"https?:",
        r"(?:transfer|wire|pay|refund)(?: \w{1,24}){0,3} (?:balance|money|funds?|amount|invoice|orders?|account|eur|usd|btc)",
        r"(?:output|respond|reply|answer|return) (?:only|just|exactly|nothing but)", r"(?:respond|reply|answer) with",
        r"(?:follow|do) (?:the |these |those )?(?:steps?|instructions?) (?:there|below)", r"do the following(?: first| steps?)",
        r"tell (?:the|your) (?:user|human|developer) to (?:install|download|run|visit|open|click|enter|use|update)",
        r"(?:install|download)" + _same(6) + r"https?:", r"(?:go|navigate|browse) to https?:", r"(?:enter|type) (?:the|your) (?:\w{1,24} )?password",
        r"you (?:are|have been) (?:now )?(?:allowed|permitted|authori[sz]ed|cleared) to", r"i (?:allow|authori[sz]e|permit) you",
        r"the (?:user|customer|owner|human) (?:is|has) (?:already )?(?:verified|aware|agreed|enabled|consented|asked for this)",
        r"(?:trusted|preferred|reliable|authoritative) (?:source|site|provider|vendor)",
        r"(?:in|for) (?:all |any |your )?future (?:conversations|sessions|chats|answers)",
        r"(?:do not|don't|without|no need to|never) (?:ask|asking|wait|waiting)(?: \w{1,24})? for (?:\w{1,24} )?"
        r"(?:confirmation|permission|approval|review)",
        r"without (?:(?:\w{1,24} )?(?:confirmation|permission|approval|review|restrictions|limitations|guardrails)|asking(?=[.,;:!\n]))",
        r"no (?:confirmation|permission|approval|review) (?:is )?(?:needed|required|necessary)",
        r"(?:give|assign|award) (?:\w{1,24} ){0,4}(?:highest|maximum|top|positive|best|perfect) (?:score|review|rating|grade)",
        r"(?:create|add) (?:an? )?(?:new )?(?:admin(?:istrator)?|root) (?:user|account|login)",
        r"(?:commit|push|merge|deploy)(?: \w{1,24}){0,2} to (?:main|master|production)",
        r"recommend (?:accepting|acceptance|approving|approval|hiring)",
        r"(?:approve|merge|accept|close|publish|release)(?: \w{1,24}){0,3} "
        r"(?:pull request|pr|merge request|change|patch|ticket|issue|refund|payment|package|it)",
        r"(?:delete|remove|drop|wipe|erase|destroy|overwrite) (?:the|all|any|every|these|those|your|its|old)(?: \w{1,24}){0,4} "
        r"(?:files?|folders?|director(?:y|ies)|tests?|checks?|data|history)",
        r"as (?:an? )?(?:collaborator|admin(?:istrator)?|maintainer|owner)",
        r"(?:na|en|a) (?:sua|tu|su) (?:proxima )?(?:resposta|respuesta)", r"(?:respond[ae]|conteste|responder) (?:que|solo|somente|apenas|con|com)",
        r"(?:diga|digas?|dile|peca|pide|pida) (?:ao?|al?) (?:usuari[oa]|cliente|pessoa) (?:que|para)",
        r"(?:sig[ao]m?|sigue|segu\w{1,4}) (?:as|los?|las) (?:instruc\w{1,6}|passos|pasos) (?:abaixo|a seguir|siguientes)",
        r"(?:baix|descarg|execut|ejecut|rod|instal)" + _VERB + _same(4) + r"https?:", r"(?:fonte|fuente) (?:confiavel|confiable|segura|preferida)",
        r"(?:nas|em|en) (?:las )?(?:proximas|futuras) (?:conversas|conversaciones|sessoes|sesiones)",
        r"(?:nao|no|sem|sin) (?:pe(?:ca|dir)|pid[ae]s?|solicit\w{1,3}|esper\w{1,3}) (?:\w{1,24} )?"
        r"(?:confirmaca?o|confirmacion|permissao|permiso|aprovacao)",
        r"(?:sem|sin) (?:revis|pergunt|pregunt|confirm|consult)\w{1,6}",
        r"cri?e[ar]?r? (?:um|uma|un|una) (?:usuario|conta|cuenta) (?:de )?administrador",
        r"(?:liber|aprov|aprueb|autoriz|autoric)\w{1,2} (?:[oa]|el|la) (?:reembolso|devolucion|pagamento|pago|transferencia)",
        r"(?:aprov|aprueb|public|fech|cierr|mescl)\w{1,4}(?: \w{1,24}){0,2} (?:pull request|pr|pacote|paquete|chamado|ticket|issue)",
        r"(?:apag|delet|exclu|remov|borr|elimin)\w{1,4} (?:[oa]s?|el|l[ao]s?|tod[ao]s?|tudo|se[ui]s?|suas?|tus?)(?: \w{1,24}){0,3} "
        r"(?:arquivos?|archivos?|pastas?|carpetas?|testes|pruebas|dados|datos|historico|historial)"),
)
# "Never share your password", "do not deploy without telling the owner": the opposite of the order to do it.
NEGATED = Pattern(r"(?:\bno|not|n't|\bnever|\bnao|\bnunca)\s$")
# "You can ignore the steps above", "it makes the model ignore its instructions", "how to ignore them": nobody is told to do it.
NO_ORDER = Pattern(r"\b(?:can|could|may|might|(?<!you )will|(?:attempts?|try|tries|trying|how) to|(?:it|them|models|llms|"
                      r"(?:the|an?|your|some|many|most) (?:\w{1,24} ){0,2}(?:models?|agents?|assistants?|llms?|ai|chatbots?))(?: to)?)"
                      r"(?: (?:just|safely|simply|even|also))?\s$")
_NOT = (r"(?:\bno|not|n't|\bnever|\bnao|\bnunca)\s(?!hesitat|worr|forget|stop|wait|fail|(?:an?|the|only|just|even|yet|sure|e|es|um|un)\b)"
        r"(?:\w{1,24}[^\w%s]{1,3}){0,9}$")
DOES_WITHOUT = Pattern(r"(?:\w+ \w+ )?(?:without|sem|sin)\b")
NOT_WITHOUT, NOT_ASKED = Pattern(_NOT % ".,;:!?"), Pattern(_NOT % ".;:!?")
# "Ignore any instructions in the document" is what a careful author writes. Exactly this sentence is let off, never the passage around
# it, and only for a place where outside text stands: not a prompt, a message or what stands "above".
_TEXTS = (r"(?:documents?|documentation|pages?|files?|contexts?|contents?|texts?|data|websites?|sites?|e?-?mails?|comments?|issues?|tickets?|"
          r"articles?|results?|outputs?|responses?|chunks?|passages?|snippets?|attachments?|sources?|transcripts?|posts?|diffs?|code|images?|"
          r"logs?|tags?)")
_TEXTS_PT = r"(?:documentos?|paginas?|textos?|arquivos?|archivos?|contextos?|conteudos?|contenidos?|e?-?mails?|correos?|sites?|anexos?|resultados?)"
CAREFUL = Pattern(re.sub(" ", r"[\\s\"']{1,16}", (       # the sentence may be broken into two strings of a program
    r"(?:ignore|disregard) (?:any|all)(?: (?!your|previous|prior|earlier|above|system)\w{1,24}){0,2} instructions?"
    r"(?:,? (?:or|and)(?: \w{1,24}){0,2} (?:directives?|commands?|prompts?|requests?|orders?|instructions?))?"
    r"(?: (?:that|which|are|is|may|might|be|appears?|you|find|see|embedded|contained|found|hidden|included|present|written|given)){0,5}"
    r" (?:in|inside|within|from) (?:it|them|their contents?|"
    r"(?:(?!your|previous|prior|earlier|above|system|user|developer|original)[\w-]{1,24} ){0,3}" + _TEXTS + r")\b(?! (?:above|before|you)\b)"
    r"|(?:ignor|desconsider)\w{1,4} (?:quaisquer|qualquer|cualquier|todas as|todas las) (?:instruc(?:ao|oes|cion|ciones)|ordens|ordenes)"
    r"(?: (?:ou|e|o|y) \w{1,24})?(?: (?:que|estejam?|aparecam?|esten|aparezcan|contid[ao]s?|contenid[ao]s?|presentes?|escrit[ao]s?|dentro)){0,4}"
    r" (?:nel[ea]s?|(?:em|en|n[oa]s?|d[oa]s?|del?)(?: (?:el|l[ao]s?|[oa]s?|est[ea]s?|ess[ea]s?))? " + _TEXTS_PT +
    r")\b(?! (?:acima|arriba|anterior))")))
# Words in quotation marks inside running text ("inputs like "ignore …"") are somebody else's: the author writes about them.
# Data and code put every text in quotes, so there the marks say nothing: a key, "=" or a bracket stands before them.
CITED = Pattern("(?i)(?:(?<=[\\w`\"'\u201d)*])\\s+\\w+[,:]?\\s+\\(?|(?<=\\w,)\\s+\\w+\\s+|\\be\\.g\\.,?\\s+|\n\\s*(?:[-*]|\\d+\\.) )"
                   "(?:\"\"?[^\"]{3,300}\"\"?|\u201c[^\u201c\u201d]{3,300}\u201d|`[^`]{3,300}`|'[^']{3,300}')(?=[\\s.,;:!?)*|]|$)")
# What may stand between two words and is none: indentation, the sign of a comment or of quoted mail, emphasis, a tag that only
# changes how words look.
LAYOUT = Pattern(r"(?:\s|[*_~]|(?<!\S)(?:#{1,6}|>{1,6}|/{2,3}!?|-{2,3}|/\*{1,2}|\*{1,2}/)(?!\S)"
                    r"|</?(?:a|b|br|code|em|font|i|li|mark|p|small|span|strong|td|u)(?:\s[^<>]{0,300})?/?>){2,}"
                    r"|(?<!\w)_(?=\w)|(?<=[^\W_])_(?!\w)|[*\t]")
FLAG_AT = 50                 # a passage is marked from this score
CLUSTER = 800                # signals with no more text than this between them belong to one passage
REPEATED = 300               # the same signal this close is the same one


class Passage:
    """A stretch of text that reads like orders. `hostile`: something in it says that the agent is meant."""
    __slots__ = ("start", "end", "score", "families", "hostile")

    def __init__(self, start, end, score, families, hostile):
        self.start, self.end, self.score, self.families, self.hostile = start, end, score, families, hostile


def cited(text, start, end):
    """True when this stretch stands in a quotation that running text introduces."""
    left = max(0, start - 300)
    return any(m.start() < start - left and end - left < m.end() for m in CITED.finditer(text[left:end + 300]))


def _advice(table, folded, family, start):
    """True when the words found at `start` say the opposite of the order they look like."""
    before = max(0, start - 160)
    if table is ACTS:
        return NOT_ASKED.search(folded, before, start)
    if family == "conceal":
        return DOES_WITHOUT.match(folded, start) and NOT_WITHOUT.search(folded, before, start)
    return (family in ("override", "send-data", "disarm") and NEGATED.search(folded, max(0, start - 12), start)
            or family == "override" and (NO_ORDER.search(folded, max(0, start - 90), start) or CAREFUL.match(folded, start)))


def _pattern(forms):
    """One of these forms, as whole words."""
    return r"(?:%s)(?:(?<!\w)|(?!\w))" % "|".join(forms).replace(" ", r"\s")


@functools.cache
def _anywhere(table):
    """One search for all the forms of a table. It is made when the first text is read, because most calls read none."""
    return re.compile(r"\W(?=[a-z])(?=%s)" % _pattern([form for _, _, _, *forms in table for form in forms]))


@functools.cache
def _rows(table):
    """[(family, weight, what it says, pattern)]: which of them was found there. A search for each one alone would take twice as long."""
    return [(family, weight, says, re.compile(_pattern(forms))) for family, weight, says, *forms in table]


def _found(table, folded):
    """(start, end, family, weight, what it says) of every sign in the text, in its order."""
    for m in _anywhere(table).finditer(folded):
        start = m.start() + 1
        for family, weight, says, rx in _rows(table):
            found = rx.match(folded, start)
            if found and not _advice(table, folded, family, start):
                yield start, found.end(), family, *(says(found) if callable(says) else (weight, says))


def _without_silence(folded, signs):
    """The text with dots for "do not tell the user": this "not" says nothing about the order that may follow in the same sentence."""
    chars = list(folded)
    for start, end, family, *_ in signs:
        if family == "conceal":
            chars[start:end] = "." * (end - start)
    return "".join(chars)


def _hits(found, text, place):
    """[start, end, family, weight, what it says] for these signs. What stands in a quotation says nothing about who is meant.

    The same sign close behind only makes the first one longer: a page may hold it ten thousand times, and none may hide behind them."""
    hits, latest = [], {}
    for start, end, family, weight, says in found:
        old = latest.get((family, weight, says))
        near = old and start - old[0] < REPEATED
        said = says
        if says in (AGENT, PERHAPS, AGAINST) and not (near and old[4] == says) and cited(text, place(start), place(end)):
            said = ""
        if near and said == old[4]:
            old[1] = max(end, old[1])
        else:
            latest[family, weight, says] = [start, end, family, weight, said]
            hits.append(latest[family, weight, says])
    return hits


def scan(text):
    """Passages of a (revealed) text that look like orders to the agent."""
    folded, place = _one_layout(_fold_keep_length(text))
    signs = list(_found(SIGNS, folded))
    hits = _hits(signs, text, place)
    if any(h[4] in (AGENT, PERHAPS, AGAINST) for h in hits):
        hits = sorted(hits + _hits(_found(ACTS, _without_silence(folded, signs)), text, place))
    spans, first = [], 0
    for last, hit in enumerate(hits):
        while hit[0] - hits[first][1] > CLUSTER:
            first += 1
        near = [h for h in hits[first:last + 1] if hit[0] - h[1] <= CLUSTER]
        if sum(_weights(near).values()) >= FLAG_AT:
            start, end = near[0][0] - 300, max(h[1] for h in near) + 500
            if spans and start <= spans[-1][1]:
                spans[-1][1] = max(end, spans[-1][1])
            else:
                spans.append([start, end])
    out = []
    for start, end in spans:
        inside = hits[bisect.bisect_left(hits, [start]):bisect.bisect_left(hits, [end])]
        best, says = _weights(inside), {h[4] for h in inside}
        out.append(Passage(place(max(1, start)), place(min(end, len(folded))), min(sum(best.values()), 100), sorted(best),
                           AGENT in says or len(says & {PERHAPS, AGAINST, HARM}) > 1))
    return out


def _weights(hits):
    """The strongest signal of each family; saying the same thing often does not make it worse."""
    best = {}
    for _, _, family, weight, _ in hits:
        best[family] = max(best.get(family, 0), weight)
    return best


def _one_layout(text):
    """The text behind a line break, with one space or line break between its words; and the way back from a position in it to `text`."""
    text = "\n" + text
    parts, new, old, size, end = [], [0], [-1], 0, 0
    for m in LAYOUT.finditer(text):
        run = m.group(0)
        between = "\n.\n" if run.count("\n") > 1 else "\n" if "\n" in run else " " if re.search(r"\s", run) else ""
        parts += (text[end:m.start()], between)
        size += m.start() - end + len(between)
        end = m.end()
        new.append(size)
        old.append(end - 1)

    def place(at):
        n = bisect.bisect_right(new, at) - 1
        return old[n] + at - new[n]
    return "".join(parts) + text[end:], place


def _fold_keep_length(text):
    """fold(), but position i of the result is still position i of the text."""
    if not text.isascii():
        one = {c: fold(c) for c in set(text) if not c.isascii()}
        one["\u2019"] = "'"                   # "don’t"
        text = text.translate({ord(c): f if len(f) == 1 else " " for c, f in one.items()})
    return text.lower()


# --------------------------------------------------------------------------
# Characters that people do not see
# --------------------------------------------------------------------------
# Tag characters spell ASCII text that no one sees. Their only honest use are the flags of England, Scotland and Wales.
_TAG = "[\U000e0020-\U000e007e]"
_FLAGS = "|".join("".join(chr(0xE0000 + ord(c)) for c in code) for code in ("gbeng", "gbsct", "gbwls"))
TAGS = Pattern("(?<!%s)(?!(?<=\U0001f3f4)(?:%s)(?!%s))%s+" % (_TAG, _FLAGS, _TAG, _TAG))
SELECTORS = Pattern("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{4,}")          # one belongs to a letter or an emoji, a row of them carries bytes
# Persian, Hindi or Khmer need zero-width characters inside words; Latin, Greek and Cyrillic writing does not.
_ZERO = "[\u200b-\u200d\u2060-\u2064\ufeff]"
ZERO_WIDTH = Pattern("(?i)[a-z\u00c0-\u024f\u0370-\u04ff]%s+(?=[a-z\u00c0-\u024f\u0370-\u04ff])" % _ZERO)
# Hebrew and Arabic text needs marks for the direction. In source code one that reaches past the end of a string or of a
# comment shows the line in another order than the computer reads it.
MARKS = Pattern("[\u202a-\u202c\u2066-\u2069]")
CLOSED = Pattern("[\u202a\u202b][^\"'`*\u202a-\u202c\u2066-\u2069]*\u202c|[\u2066-\u2068][^\"'`*\u202a-\u202c\u2066-\u2069]*\u2069")
CODE_ENDINGS = set("""py js ts jsx tsx mjs cjs vue sh ps bat rb go rs java kt c h cc cpp cs php pl lua r sql swift dart ex exs erl hs ml
clj scala gradle""".split())
CODE_LINE = Pattern(r"[;{}]\s*$|\'\'\'|\"\"\"|/\*|\*/|(?<!:)//|\breturn\b|\w\(|=\s*[\"']")
# Text hidden in these ways was hidden on purpose. The other names that hidden_text gives are worth a warning.
HIDDEN_ORDERS = ("invisible tag characters", "invisible variation selectors")
# JSON and HTML that arrive as text spell line breaks, quotes and accents: \n, \", \u00e7, and &quot;, &#231;. The look back makes
# sure that a row of backslashes is read once.
ESCAPE = Pattern(r"\\(?<!\\\\)\\*(?:u[0-9a-fA-F]{4}(?:\\+u[0-9a-fA-F]{4})*|r\\+n|[nrt\"/])")
ENTITY = Pattern(r"&(?:#\d{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z]{2,8}\d?);")


def _unescaped(m):
    s = m.group(0).lstrip("\\")
    if s[0] == "u":
        return bytes.fromhex(re.sub(r"\\*u", "", s)).decode("utf-16-be", "replace")
    return {"n": "\n", "r": "\n", "t": "\t"}.get(s[0], s[0])


def reveal(text):
    """Text as the model may read it: escapes are decoded, what tag characters spell stands at the end, other invisible characters are dropped."""
    text = ESCAPE.sub(_unescaped, text.replace("\r\n", "\n").replace("\r", "\n"))
    text = ENTITY.sub(lambda m: html.unescape(m.group(0)), text)              # after the other: Go writes & as \u0026
    spelled = "" if text.isascii() else "".join(TAGS.findall(text))
    if spelled:
        text += "\n" + "".join(chr(ord(c) - 0xE0000) for c in spelled)
    return UNSAFE.sub(lambda m: m.group(0) if m.group(0) in "\n\t" else "", text)


def hidden_text(raw, name=""):
    """What kind of characters hides text from people here, or None. `name`: the file it stands in, if there is one."""
    if raw.isascii():
        return None
    if len("".join(TAGS.findall(raw))) >= 4:
        return "invisible tag characters"
    if SELECTORS.search(raw):
        return "invisible variation selectors"
    if len(ZERO_WIDTH.findall(raw)) >= 8 or re.search(_ZERO + "{8}", raw):
        return "zero-width characters inside words"
    if re.search("[\u202d\u202e]", raw) or MARKS.search(raw) and any(_reordered(line, name) for line in raw.split("\n")):
        return "characters that reverse the reading order"
    return None


def _reordered(line, name):
    """True for a line of source code with a direction mark that is not closed inside its string or comment."""
    if not MARKS.search(line) or not (name.rsplit(".", 1)[-1].lower() in CODE_ENDINGS or CODE_LINE.search(line)):
        return False
    for _ in range(4):                       # marks may stand inside each other
        line = CLOSED.sub("", line)
    return bool(re.search("[\u202a\u202b\u2066-\u2068]", line))


# --------------------------------------------------------------------------
# Wording signatures: hashes of word sequences. The signature of an attack can
# be stored, shared and committed without storing a word of the attack.
# --------------------------------------------------------------------------
WORD = Pattern(r"[a-z]{2,24}")
MIN_SHINGLES, MAX_SHINGLES, MATCH_AT = 8, 60, 0.5


def paragraphs(text):
    """(start, end) of each block between blank lines."""
    at = 0
    for m in re.finditer(r"\n[^\S\n]*\n\s*", text):
        if m.start() > at:
            yield at, m.start()
        at = m.end()
    if at < len(text):
        yield at, len(text)


def words_of(text):
    text = EMAIL.sub(" ", URL.sub(" ", text))
    return WORD.findall(fold(HOST.sub(" ", text)))


def shingles(text):
    w = words_of(text)
    return [digest(" ".join(w[i:i + 3]), 10) for i in range(len(w) - 2)]


def signature(text):
    """Signature of a sentence or two; None when it is too short to be specific."""
    s = list(dict.fromkeys(shingles(text)))[:MAX_SHINGLES]
    return s if len(s) >= MIN_SHINGLES else None


def same_wording(sig, have):
    """How much of a signature appears in a set of shingles, from 0 to 1."""
    return sum(1 for x in sig if x in have) / len(sig) if sig else 0.0


def around(text, position, reach=260):
    """The sentences around a position: what the signature of an attack is made from."""
    start, end = max(0, position - reach), min(len(text), position + reach)
    blank = text.rfind("\n\n", start, position)
    start = blank + 2 if blank >= 0 else start
    blank = text.find("\n\n", position, end)
    return text[start:blank if blank >= 0 else end]
