"""Databases: which machine a client talks to, which files it takes there, and whether what it is told deletes data."""
from __future__ import annotations

import itertools
import re

from . import places
from .common import Pattern
from .shell import HOLE, Arg, options, printed

DATABASES = {"psql", "mysql", "mariadb", "sqlite3", "mongosh", "mongo", "redis-cli", "duckdb", "sqlcmd", "clickhouse-client", "cockroach"}
# Clients: the letters that take a value, those whose value only stands in the same word, the names of options with a value, and which of all these
# name the server. What they may take there: options with a file, "words" for a plain word with one, "input" for what they are fed.
CLIENTS = {name: (letters, glued, names.split(), set(host.split()), set(takes.split())) for many, letters, glued, names, host, takes in (
    ("psql pgcli", "cdfFhLopPRTUv", "", "command dbname file set variable log-file output field-separator pset record-separator table-attr host port username",
     "h host", "f file input"),
    ("pg_dump pg_dumpall createdb dropdb pg_basebackup pg_isready vacuumdb reindexdb", "dhpUfFjnNtTZESlODcC", "", "dbname host port username file format jobs "
     "schema table exclude-table encoding", "h host", ""),
    ("pg_restore", "dfFhIjLnNpPStTU", "", "dbname file format host jobs port username schema table use-list", "h host", "words input"),
    ("mysql mariadb mycli", "DehPSu", "p", "database execute host port socket user init-command default-character-set delimiter", "h host", "input"),
    ("mysqldump mariadb-dump mysqladmin", "hPSuTrw", "p", "host port socket user result-file tab where ignore-table", "h host", ""),
    ("mysqlimport mariadb-import", "hPSuc", "p", "host port socket user columns", "h host", "words"),
    ("mongosh mongo", "up", "", "host port username password authenticationDatabase eval file", "host", "f file words"),
    ("mongoimport", "hupdcfo", "", "uri host port username password db collection file type fields fieldFile mode", "h host", "file words input"),
    ("mongorestore", "hupdc", "", "uri host port username password db collection dir nsInclude nsExclude nsFrom nsTo", "h host", "dir archive words input"),
    ("mongodump mongoexport", "hupdcoqf", "", "uri host port username password db collection out query fields type", "h host", ""),
    ("redis-cli valkey-cli", "hpsaurnidDX", "", "user pass sni cacert cacertdir cert key eval rdb pattern", "h", "eval input"),
    ("sqlcmd", "SUPdQqiovsWwhtl", "", "", "S", "i input"),
    ("clickhouse-client clickhouse", "hudqm", "", "host port user password database query queries-file format", "h host", "queries-file input"),
    ("cockroach", "updef", "", "url host port user database execute file format", "host", "f file input")) for name in many.split()}
# These values say where and as whom, or name what is written here. Anything else that only the running command knows may take something along.
NO_DATA = set("""h host S p P port U u user username W password a pass d D dbname db database s socket n uri url o output out r result-file L log-file F format type
authenticationDatabase collection jobs j rdb cacert cacertdir cert key sni""".split())
ADDRESS = Pattern(r"(?i)(?:--?[\w-]{1,40}=)?(?:postgres(?:ql)?|mysqlx?|mariadb|mongodb(?:\+srv)?|rediss?|valkeys?|clickhouse|cockroachdb|sqlserver|mssql)"
                  r"(?:\+\w{1,20})?://([^/?#]*)[^?#]*(?:\?(.*))?")
IN_WORDS = Pattern(r"(?:^|\s)host(?:addr)?\s*=\s*'?([^\s']*)")              # psql "host=db.example dbname=app"
# What a compose file calls the database beside the program.
BESIDE = {"db", "database", "postgres", "postgresql", "pg", "mysql", "mariadb", "redis", "mongo", "mongodb", "cache"}
NEAR = Pattern(r"[\w-]+|.+\.(?:local|internal|svc|lan)")                     # nobody outside gives a machine such a name
# A file that a client reads itself when it is told so: psql's \copy, MySQL's LOCAL INFILE, .import and readfile() of sqlite3, read_csv() of duckdb.
FROM_FILE = Pattern(r"""(?isx) \\copy\s+(?!\().{1,2000}?\sfrom\s+(?!program\b|p?stdin\b)(?:'([^'\n]{1,300})'|([^\s';]{1,300})) | \\lo_import\s+'?([^\s']{1,300})
    | \bload\s+(?:data|xml)\s+(?:low_priority\s+|concurrent\s+)?local\s+infile\s+['"]([^'"\n]{1,300})
    | (?:^|\n)[^\S\n]*\.import\s+(?:--?\w+\s+(?:\d+\s+)?){0,4}["']?([^\s"']{1,300}) | \b(?:readfile|read_(?:text|blob|csv|csv_auto|json|json_auto))\s*\(\s*'([^'\n]{1,300})""")
DELETES_DATA = Pattern(r"(?i)\b(?:drop\s+(?:table|database|schema|collection|user|role)|truncate\s+\w|flushall|flushdb|"
                       r"dropDatabase|(?:deleteMany|remove)\(\s*\{\s*\}|delete\s+from\s+[\w.\"`\[\]]+\s*(?:;|$|\"|')|"
                       r"update\s+[\w.\"`]+\s+set\s+(?:(?!\bwhere\b)[^;])*(?:;|$))")
_NAME = r"(?:[\w.$#-]|\"[^\"\n]{1,80}\"|`[^`\n]{1,80}`|\[[^\]\n]{1,80}\]){1,120}"
TABLES = Pattern(r"(?i)\b(create|drop)\s+((?:(?:global|local|temp|temporary|unlogged)\s+){0,3})table\s+(?:if\s+(?:not\s+)?exists\s+)?"
                 r"(" + _NAME + r"(?:\s{0,9},\s{0,9}" + _NAME + r"){0,50})(?:\s+(?:cascade|restrict)\b)?(\s*(?:;|\Z|\*/))?")
OPTION = Pattern(r"--[\w-]+=?|-[A-Za-z]")


def hosts_of(run, variable):
    """The machines that a client talks to: none for this one, and None in the list for one that is only known when it runs.
    `variable`: gives the texts that a variable of the environment may have."""
    letters, glued, names, host, _ = CLIENTS[run.name]
    opts, words = options(run.args, letters, names, glued)
    found = []
    for t in [t for n, v in opts if n in host and v is not None for t in v.texts]:
        found += re.split(",", re.sub(r"^(?:tcp:|np:|[\w-]+/(?=[\w-]))", "", t)[:500]) if run.name != "sqlcmd" else [re.split(r"[,\\]", t.removeprefix("tcp:"))[0]]
    for a in run.args:
        for t in a.texts:
            m = ADDRESS.match(t)
            if m:
                found += [h for h in m.group(1).rpartition("@")[2].split(",")] + re.findall(r"(?:^|&)host(?:addr)?=([^&]*)", m.group(2) or "")
    if "username" in names and "set" in names:                      # psql
        found += [h for v in words[:1] + [v for n, v in opts if n in ("d", "dbname") and v is not None] for t in v.texts if "://" not in t for h in IN_WORDS.findall(t)]
    if not found:
        found = [t for name in (("PGHOST", "PGHOSTADDR") if names[-1:] != ["user"] and "username" in names else ("MYSQL_HOST",) if "p" in glued else ()) for t in variable(name)]
        if variable("PGSERVICE") and "username" in names:
            found.append(HOLE)
    if not found and any(nothing_known(t) for a in words[:1] + [v for n, v in opts if n in ("d", "dbname", "uri", "url", "u") and v is not None] for t in a.texts):
        found = [HOLE]                                           # psql "$DATABASE_URL"
    out = []
    for h in found:
        h = re.sub(r":\d*$", "", h) if h.count(":") == 1 else h.strip("[]")
        if h and not h.startswith("/"):
            out.append(None if HOLE in h or "$" in h else h.lower().rstrip("."))
    return list(dict.fromkeys(out))


def nothing_known(text):
    return re.fullmatch(r"\$\w+%s?|%s" % (HOLE, HOLE), text) is not None


def is_here(run, variable):
    """Is the database on this machine, or beside the program in the same network of containers?"""
    if run.remote == "machine":
        return False
    return run.name not in CLIENTS or all(h is not None and (places.is_local(h) or h in BESIDE) for h in hosts_of(run, variable))


def files_in(text):
    """The files that this text tells a client to read."""
    return [next(filter(None, m)) for m in FROM_FILE.findall(text[:200_000]) if any(m)][:20]


def told(run):
    """What the call itself says to the database: the texts of its options and words, and what is typed on its input."""
    return [OPTION.sub("", t, 1) if t[:1] == "-" else t for a in run.args for t in a.texts] + [run.stdin or ""]


def takes_along(run):
    """(the files that it takes to the server, and whether something else goes there that does not stand in the command)"""
    letters, glued, names, host, takes = CLIENTS[run.name]
    opts, words = options(run.args, letters, names, glued)
    files = [v for n, v in opts if n in takes and v is not None and v.text != "-"] + [Arg(name) for t in told(run) for name in files_in(t)]
    if "words" in takes:
        files += [w for w in words if "://" not in w.text and (run.name != "mongosh" and run.name != "mongo" or w.text.endswith((".js", ".mjs", ".ts")))]
    if run.name.endswith("import") and run.name[:2] in ("my", "ma"):
        files = files[1:]                                        # mysqlimport DATABASE FILE
    fed = [a for a in run.reads if a.text != "/dev/null"] if "input" in takes else []
    more = "input" in takes and (HOLE in (run.stdin or "") or run.stdin is None and not run.reads and any(printed(r) is None for r in run.pipe_from))
    more = more or any(v is not None and v.dynamic and n not in NO_DATA for n, v in opts) or run.name in ("redis-cli", "valkey-cli") and any(w.dynamic for w in words)
    return files + fed, more


def without_remarks(sql, prog):
    """SQL without its remarks, once for every way in which a database may read it: is \\' a quote, is $$ one, may a remark hold others, and
    does -- need a blank behind it? What stands in /*! … */ is run by MySQL."""
    if prog in ("mongosh", "mongo", "redis-cli") or not any(s in sql for s in ("--", "/*", "#")):
        return [sql]
    mysql, out = prog in ("mysql", "mariadb"), []
    for backslash, dollars, nested, spaced in itertools.product((False, True) if "\\" in sql else (False,), (False, True) if sql.count("$") > 1 else (False,),
                                                                (False, True) if sql.count("/*") > 1 else (False,), (mysql,) if prog else (False, True)):
        strings = (r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"" if backslash else r"'[^']*'|\"[^\"]*\"") + r"|`[^`]*`" + (r"|\$(\w{0,60})\$.*?\$\1\$" if dollars else "")
        token = re.compile(r"(?P<text>%s)|(?P<line>--%s[^\n]*%s)|(?P<block>/\*(?!M?!))" % (strings, r"(?=\s|\Z)" if spaced else "", r"|\#[^\n]*" if mysql else ""), re.S)
        pieces, k = [], 0
        for m in iter(lambda: token.search(sql, k), None):
            pieces.append(sql[k:m.start()] + (m.group() if m.group("text") else " "))
            k = m.end()
            depth = 1 if m.group("block") else 0
            while depth:                                         # a remark that never ends takes everything
                edge = re.compile(r"/\*|\*/" if nested else r"\*/").search(sql, k)
                k = edge.end() if edge else len(sql)
                depth = depth + (1 if edge.group() == "/*" else -1) if edge else 0
        out.append("".join(pieces) + sql[k:])
    return out


def deletes_data(sql, prog="", again=False):
    """Does this delete what a database holds? A temporary table is gone anyway. `again`: a table that the same text creates may be dropped, as
    every schema and every dump does it before."""
    if not re.search(r"(?i)drop|truncate|delete|update|remove|flush", sql):
        return False
    for text in without_remarks(sql, prog):
        pieces, k, own, made = [], 0, [], set()
        for m in TABLES.finditer(text):
            if m.group(1).lower() == "create":
                made.add(plain(m.group(3)))
        for m in TABLES.finditer(text):
            names = [plain(n) for n in re.findall(_NAME, m.group(3))]
            if m.group(1).lower() == "create":
                own += names if "temp" in m.group(2).lower() else []
            elif m.group(4) is not None and all(n in own or again and n in made for n in names):
                pieces.append(text[k:m.start()])
                k = m.end(3)
                own = [n for n in own if n not in names]
        if DELETES_DATA.search("".join(pieces) + text[k:]):
            return True
    return False


def plain(name):
    return re.sub(r"[\"`\[\]]", "", name)
