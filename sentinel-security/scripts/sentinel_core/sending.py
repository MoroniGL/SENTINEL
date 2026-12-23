"""Where a piece of code sends something: the hosts that it names or puts together, and which of them get a body, a file or a secret.

A destination that shows only when the code runs is asked about, also when the same code names a harmless one.
"""
from __future__ import annotations

import re
from bisect import bisect_left
from operator import itemgetter

from . import detect, places
from .common import Pattern
from .flow import FILLED, INSIDE, MANY, PLUS, split, within
from .shell import HOLE

# Code that connects somewhere, and the calls that go to an address. x.get("name", y) and x.fetch(:name) look something up.
NET = Pattern(r"\b(?:requests(?=\.\w|\s+as\b|\s*[\n;,'\"]|\s*$)|(?:url|http)lib\w*(?!\.parse)|httpx|aiohttp"
                 r"|http\.client|socket|smtplib|ftplib|paramiko|webbrowser"
                 r"|fetch(?=\s*[(;,)?])|axios|sendBeacon|XMLHttpRequest|WebSocket|net\.(?:connect|createConnection|Socket)|https?\.(?:request|get)"
                 r"|Net::HTTP|LWP::|HTTP::Tiny|open_connection|IO::Socket|TCPSocket|curl_(?:init|exec|setopt\w*)|fsockopen|open-uri|URI\.open"
                 r"|Faraday|HTTParty|RestClient|goto|window\.open"
                 r"|http\.(?:Get|Head|Post\w*|NewRequest\w*|DefaultClient|Client)|net\.Dial\w*|HttpClient|HttpRequest|Http\w*Connection|openConnection|openStream"
                 r"|OkHttpClient|URLSession|reqwest|ureq|TcpStream|Req\.\w+|HTTPoison|HTTP\.\w+)\b|(?:\blocation(?:\.href)?|\.src)\s*=(?!=)|\blocation\.(?:assign|replace)\b"
                 r"|\b(?:get|head|post|put|patch|delete|request|ajax|got|ky|needle|superagent|file_get_contents)\s*[(\s]\s*"
                 r"(?:['\"$]?\w+['\"]?\s*,\s*)?['\"`](?:https?|wss?)://|\b(?:request|ajax|got|ky|needle|superagent)\s*\(\s*\{")
ASKS = Pattern(r"\b(?:http\.(?:Get|Head|NewRequest\w*)|newBuilder|fetch|axios(?:\.(?!create)\w+)?|got(?:\.\w+)?|ky(?:\.\w+)?|needle|superagent"
                  r"|requests\.(?![sS]ession)\w+|httpx\.(?!\w*Client)\w+|urlopen|Request|file_get_contents|stream_context_create)\b"
                  r"|(?:\.|->|::)(?:head|request|ajax|open|goto|(?:get|fetch)\b(?!\s*\(\s*(?::\w|['\"][\w.-]+['\"]\s*,\s*(?!\w+\s*=|\{))))\b")
# These connect to a host, or prepare it: connect(("x", 443)), HTTPSConnection("x"), axios.create({baseURL: "https://x"}).
DIALS = Pattern(r"(?<!sqlite3\.)\b(?:net\.Dial\w*|TcpStream::connect|connect(?:_ex)?|create_connection|open_connection|HTTPS?Connection|SMTP(?:_SSL)?|FTP(?:_TLS)?"
                   r"|(?:TCP|UDP)Socket\.new|Net::HTTP\.(?:new|start)|createConnection|p?fsockopen"
                   r"|axios\.create|got\.extend|ky\.(?:create|extend)|httpx\.(?:Async)?Client|TestClient)(?=\s*\()")
HOSTNAME = Pattern(r"\b(?:host(?:name)?|Peer(?:Addr|Host))['\"]?\s*(?:=>|[:=])\s*['\"]([\w.-]{3,200})(?::\d+)?['\"]")
COMMENT = Pattern(r"(?m)(?:^[ \t]*(?:#|//|/?\*)|[ \t](?:#|//)[ \t])[^\n]*\Z")            # an address in one is no destination
# What sends, whatever it is given. The routes and answers of a server that this code itself is send nothing: app.post("/x", …), and
# net.connect(3000) stays on this machine.
SENDS = Pattern(
    r"(?:@[\w.]+|\b(?:app|router|server|fastify|[Rr]oute|bp|blueprint)(?:\.|::))(?:post|put|patch|delete)\s*\(\s*['\"`]/"
    r"|\b(?:res|reply|response)\.send\w*"
    r"|\bnet\.(?:connect|createConnection)\s*\(\s*(?:\d+|\w*[pP]ort)\s*(?:\)|,\s*(?:\(|function\b|async\b|\w+\s*=>))"
    r"|(?P<sends>"
    r"(?:\.|->|::)(?i:(?P<data>post(?=\s*\(\s*(?:HttpRequest\.)?BodyPublishers)|send(?:all|mail|_message|message|_file|file|async)?|upload\w*"
    r"|stor(?:binary|lines))|post(?:_form|_json|form|json|async)?!?|sendto)(?:\b|(?<=!))(?=\s*[(<]|[ \t]+[\w'\"$@:\[{])"
    r"|(?:[hH]ttp|HTTP|[cC]lient|[sS]ession|[aA]pi|API|[cC]onn|[sS]ftp)(?:\.|->)(?i:put|patch|delete)\b"
    r"|\b(?:(?:(?<!\.)requests|httpx|axios|got|ky|needle|superagent)\.(?:post|put|patch|delete)\b"
    r"|(?:put|patch|delete)(?=\s*\(\s*['\"`]https?://)"
    r"|(?:method|type)['\"]?\s*(?:=>|[:=])\s*['\"`](?i:post|put|patch|delete)\b"
    r"|(?i:request|newrequest(?:withcontext)?|open|fetch|new|curl_setopt)(?=\s*\(\s*(?:\$?\w+\s*,\s*){0,2}['\"`]?(?:POST|PUT|PATCH|DELETE)\b)"
    r"|sendBeacon\b|Net::HTTP::(?:Post|Put|Patch|Delete)(?:\.new)?\b|CURLOPT_(?:POST\w*|UPLOAD|INFILE|CUSTOMREQUEST)\b"
    r"|(?P<dials>net\.Dial\w*(?=\s*\()|TcpStream::connect\b|(?:TCPSocket|UDPSocket|smtplib)\.\w+|Peer(?:Addr|Host)\b"
    r"|(?:create_?[cC]onnection|open_connection|p?fsockopen|stream_socket_client|WebSocket|net\.(?:connect|Socket))(?=\s*\())))")
IN_HEADERS = Pattern(r"\.(?:[hH]eaders?|(?:set|add)Header|setRequestProperty|(?:bearer_|basic_)?auth|cookies?|params)\b[^\n;]*\Z")
CONNECTS = Pattern(r"\.connect(?:_ex)?(?=\s*\(\s*(?!\)))")                   # of a socket: one that only listens sends nothing
FIELDS = Pattern(r"\s*[{\[]")
BODY = Pattern(r"\s*['\"]?(?:data|json|files?|body|content|form(?:_params)?|payload|multipart)['\"]?\s*(?::(?!:)|=>|=(?![=>~])|$)", re.I)
NO_BODY = Pattern(r"\s*(?:None\b|\w+\s*=|\{|$)")
# What is on this machine or on the page that a browser shows: files, what programs print, and what the page says or keeps.
CONTENT = Pattern(r"\b(?:(?<!\.)open\s*\(|(?:io|os|gzip|codecs)\.p?open\s*\(|read(?:File(?:Sync)?|TextFile\w*|_text|_bytes|_to_string)\b"
                     r"|(?:os|ioutil)\.(?:ReadFile|Open)|Files\.(?:read\w+|lines)|read(?:Text|Bytes|Lines)|FileInputStream|ofFile|fs::read\w*|contentsOf(?:File)?"
                     r"|Bun\.file\b|(?:File|IO)\.(?:read|binread|open|readlines|foreach)\b|file_get_contents\s*\(\s*(?!['\"]https?:)|file\s*\("
                     r"|(?:check_output|getoutput|popen|execSync|execFileSync|spawnSync|shell_exec)\b|subprocess\.(?:run|Popen)\b"
                     r"|document\.(?:body|documentElement|cookie|forms|all|querySelector\w*|getElement\w*)\b|(?:local|session)Storage\b|indexedDB\b"
                     r"|getSelection\b|(?<=\.)(?:inner(?:Text|HTML)|outerHTML|textContent)\b|(?<=page\.)content\s*\()")
HANDS_OVER = Pattern(ASKS.pattern + r"|(?:\.|->|::)(?i:post\w*|put|patch|send\w*|write|end)\b|\bsendBeacon\b|\bcurl_setopt\w*|\bNet::HTTP\S*")
ALL_VARIABLES = "the environment variables"
# Text from the network, and text that was encoded.
FETCHED = (r"(?:urlopen|requests\.\w+|httpx\.\w+|urllib\w*(?:\.\w+)*|\bfetch|axios(?:\.\w+)?|https?\.get|URI\.open|open-uri"
           r"|open\s*\(\s*['\"]https?:|Net::HTTP\S*|LWP::\w+|\bget\s*\(?\s*['\"]https?:|HTTP::Tiny"
           r"|file_get_contents\s*\(\s*['\"]https?:|curl_exec|\brecv\w*\s*\()")
DECODED = (r"(?:b(?:16|32|64|85)decode|a85decode|fromhex|unhexlify|a2b_\w+|codecs\.decode|zlib\.decompress|\batob"
           r"|Buffer\.from\s*\((?:\s*(?:'[^'\n]*'|\"[^\"\n]*\"|`[^`]*`))?[^)]{0,200}?['\"](?:base64|hex)"
           r"|base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin"
           r"|Base64\.(?:strict_|urlsafe_)?decode64|decode_base64|\bunpack\w*\s*\(?\s*['\"]|\bpack\s*\(?\s*['\"][Hhu])")
# --- the argument that says where a call goes
OPENING = Pattern(r"(?:<[^<>()]{1,200}>)?\s*(?:\?\.\s*)?\(")
ADDRESS = Pattern(r"(?i)\b(?:https?|wss?|ftps?|sftp|ssh|git|git\+https|git\+ssh)://(?:[$#]?\{[^{}\n]{0,200}\}|[^\s\"'<>`|{}]){1,2000}")
PUT_IN = Pattern(r"[$#]?\{[^{}]*\}|\$\w+")
SCHEME = Pattern(r"(?:[a-z][\w+.-]{1,20}|%s+)://" % HOLE, re.I)
UNSURE = Pattern(r"[^/]*//[^/?#]*%s" % HOLE)                                 # https://…/x, https://x.example…
WHOLE_HOST = Pattern(r"(?:\.[a-z][a-z-]+|(?:^|@)localhost|\.\d+|\])\Z", re.I)
NAME_OF_HOST = Pattern(r"([\w.-]{3,200})(?::\d+)?")
WHERE = Pattern(r"\s*['\"]?(?:url|uri|host(?:name)?|base_?url|address|Peer(?:Addr|Host))['\"]?\s*(?::(?!:)|=>|=(?![=>]))\s*", re.I)
NOT_WHERE = Pattern(r"\s*(?:['\"`]?(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|\w*(?:method|verb|type))['\"`]?|\"(?:tcp|udp|ip)[46]?\"|\$?\d+|\$?\w*port"
                       r"|\w+\s*=(?!=).*)?\s*", re.I | re.S)
OWN_SITE = Pattern(r"\b(?:fetch|sendBeacon)\s*\(\s*\Z|\.open\s*\(\s*['\"`]\w+['\"`]\s*,\s*\Z")                   # of a page
PUT_FIRST = Pattern(r"\s*\w*['\"`]" + FILLED.pattern)
# What makes a text that nobody can read before it runs, and what else brings an address that is not in the code.
HIDES = Pattern(DECODED + r"|\b(?:chr|from(?:CharCode|CodePoint)|bytes|bytearray|reversed?|translate|unescape|unquote"
                   r"|decodeURI(?:Component)?)\s*\(|rot_?13|\[\s*::\s*-1\s*\]|\.reverse\b")
ELSEWHERE = Pattern(CONTENT.pattern + r"|\bos\.environ\b|\b[gG]et_?[eE]nv\b|\benv::var\w*|\bos\.Args\b|\bprocess\.env\b|\$_(?:ENV|GET|POST|REQUEST|SERVER)\b|\$ENV\b|\bENV\b"
                       r"|\bargv\b|\bARGV\b|\binput\s*\(|\bstdin\b|\bSTDIN\b|\bgets\b")


class Sending:
    """Part of Rules: the network calls of the code that Inline reads."""

    def connects(self, flow, language, variables, keys):
        """Judges the hosts of this code: those that it only names or reads from, and those that get a body, a file, a key or every variable,
        also in the address or the headers. `variables` and `keys`: the places that all_variables() and secret_variables() found."""
        text = flow.text
        if not NET.search(text):
            return
        hosts = [(m.start(), h) for m in ADDRESS.finditer(text) for h in [host_in(PUT_IN.sub(HOLE, m.group(0)))] if h]
        hosts += [(m.start(), h) for m in HOSTNAME.finditer(text) for h in [detect.normal_host(m.group(1))] if h]
        named = [(at, h) for at, h in hosts if not COMMENT.search(text, max(0, at - 200), at)]
        used = flow.trace(named, ASKS)
        known = sorted(used, key=itemgetter(0)), flow.uses(HIDES), flow.uses(ELSEWHERE)
        dialed = [(m.start(), h) for m in DIALS.finditer(text) for h in self.goes_to(flow, m, known, True)]
        named, hosts, used = named + dialed, hosts + dialed, used + flow.trace(dialed, ASKS)
        only_asks = re.search(r"\bHttpRequest\b", text) and not re.search(r"\.(?:POST|PUT|DELETE|method)\s*\(|BodyPublishers", text)       # Java
        sends = [(m.start(), set() if m.group("data") else self.goes_to(flow, m, known, bool(m.group("dials"))))
                 for m in SENDS.finditer(text) if m.group("sends") and not (only_asks and m.group("data"))]
        sends += [(m.start(), self.goes_to(flow, m, known, True)) for m in CONNECTS.finditer(text)] if "socket" in text else []
        content = flow.uses(CONTENT, whole=True)
        for m, parts in self.calls(ASKS, text, language):
            begin, end, to = parts[0][0], parts[-1][1], self.goes_to(flow, m, known)
            hosts += [(begin, h) for h in to]
            if self.carries(m.group(0), text, parts) or to and (within(content, begin, end) or within(variables, begin, end)
                                                                or within(keys, flow.before(m.start()), end)):         # client.get(url), too
                sends.append((begin, to))
        leaks = [(at, {h}) for at, h in used if within(variables, at, flow.end_of(at))]
        if leaks or any(within(variables, parts[0][0], parts[-1][1]) for _, parts in self.calls(HANDS_OVER, text, language)):
            self.secrets_read.append(ALL_VARIABLES)
        sends += leaks + [(at, {h}) for at, h in used if within(content, at, flow.end_of(at)) or within(keys, at, flow.end_of(at))]
        sends += [(at, set()) for at in keys if IN_HEADERS.search(text, max(0, at - 200), at)]             # s.headers["x"] = key, for all that s asks
        pages = {}                                   # on a site that many people share, whose page is it?
        for m in ADDRESS.finditer(text):
            host = host_in(PUT_IN.sub(HOLE, m.group(0)))
            link = detect.link_key(PUT_IN.sub(HOLE, m.group(0))) if host and not places.one_owner(host) else None
            if link and "%e2%80%a6" not in link and not COMMENT.search(text, max(0, m.start() - 200), m.start()):
                pages.setdefault(host, set()).add(link)
        self.judge_hosts({h for _, h in hosts}, self.targets(flow, sends, used, {h for _, h in named} | {h for _, h in hosts if h == ""} or {None}), pages)

    def targets(self, flow, sends, used, named):
        """The hosts that these calls send to. One that shows no address may go to any of those that the code names."""
        there = {}
        for at, host in used:
            there.setdefault(flow.statement(at), set()).add(host)
        found = [to or there.get(flow.statement(at)) or named for at, to in sends]
        return set().union(*found, named if found and len(used) > MANY else ())

    def judge_hosts(self, hosts, targets, pages):
        if None in targets:
            self.unknown_destination()
        for host in sorted((hosts | targets) - {None, ""}):
            how = "send" if host in targets else "read"
            for link in sorted(pages.get(host, ())) or [None]:
                if link:
                    self.use(link, how != "read")
                    self.blocked(link, how)
                self.host(host, how, "", link)

    def goes_to(self, flow, m, known, dials=False):
        """The hosts that the argument of this call may name, and None when that shows only when it runs. Nothing when it says neither, as
        "/items" and self.base do; "" for fetch("/items"), which only works in a page and goes to its own site. `dials`: it takes the
        name of a host, connect("x"), and not an address."""
        used, hides, elsewhere = known
        text, found, unsure = flow.text, set(), False
        bracket = OPENING.match(text, m.end())
        place = self.address(flow, bracket.end() - 1 if bracket else flow.opening(m.start()), not bracket)
        for begin, end in self.held(flow, *place) if place and not self.spent() else ():
            address = next(iter(flow.values(begin, end)), "").strip()
            if SCHEME.match(address):
                found.add(None if UNSURE.match(address) and within(hides, begin, end) else host_in(address))
            elif dials and NAME_OF_HOST.fullmatch(address):
                found.add(detect.normal_host(NAME_OF_HOST.fullmatch(address).group(1)))
            elif address and address[0] != HOLE:
                if address.endswith(" " + HOLE):                           # "sptth".replace(…) is no path
                    found.add(None)
                elif re.match(r"/(?!/)", address) and OWN_SITE.search(text, max(0, begin - 60), begin):
                    found.add("")
            else:
                begin, end = split(PLUS, text, begin, end)[0]              # only its beginning says where it goes
                put_in = PUT_FIRST.match(text, begin, end)
                end = put_in.end() if put_in else end
                marks = used[bisect_left(used, begin, key=itemgetter(0)):bisect_left(used, end, key=itemgetter(0))]
                if marks and "://" not in address:
                    found.update(host for _, host in marks)
                elif within(hides, begin, end):
                    found.add(None)
                unsure = unsure or within(elsewhere, begin, end)
        return found or ({None} if unsure else set())

    def address(self, flow, opening, around=False):
        """Where the argument is that says where the call goes whose bracket is opened here: the first one, or the one after "POST" or a
        port. In (host, port) and {url: x} it is a part of that. `around`: these may be the brackets around {method: "POST"}."""
        text = flow.text
        for _ in range(5):
            if opening is None:
                break
            parts = [part for part in flow.parts(opening) if not NOT_WHERE.fullmatch(text, *part)]
            named = next((m for part in parts for m in [WHERE.match(text, *part)] if m), None)
            if named:
                return named.end(), next(end for begin, end in parts if begin <= named.start() < end)
            inside = INSIDE.match(text, *parts[0]) if parts and text[opening] == "(" else None
            if text[opening] == "(" and not inside:
                return parts[0] if parts else None
            if not inside and not around:
                break
            opening = inside.end() - 1 if inside else flow.opening(opening)
        return None

    def carries(self, name, text, parts):
        """Do these arguments of a network call hold something to send: a body, or the second argument of urlopen?"""
        fields = list(parts)
        for begin, _ in parts:
            opening = FIELDS.match(text, begin)
            fields += self.arguments(text, opening.end()) if opening else []
        return (any(BODY.match(text, *field) for field in fields)
                or name in ("urlopen", "Request") and len(parts) > 1 and not NO_BODY.match(text, *parts[1]))


def host_in(address):
    """The host of an address in which … stands for what shows only when the code runs; None when that decides about the host."""
    place = re.split(r"[/?#]", address.split("://", 1)[1], maxsplit=1)[0]
    host = re.sub(r"(?::[\d%s]*)?%s*\Z" % (HOLE, HOLE), "", place)
    if HOLE in host or not host or place == host + HOLE and not WHOLE_HOST.search(host):
        return None
    return detect.host_of("http://" + host)
