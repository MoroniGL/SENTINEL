#!/usr/bin/env python3
"""Compares how SENTINEL reads commands with what real shells do.

    python3 tools/compare_shells.py [SECONDS [SEED [SHELL …]]]

It builds random scripts from harmless pieces, runs them with every shell that this machine has, and looks at which of the `mark N` in a
script were run. SENTINEL has to see each of them, or say that it cannot read the script; otherwise a command could hide from it. The
scripts find no other programs than mark, cat, echo and true, and run in a temporary folder.
"""
import contextlib
import os
import random
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sentinel-security", "scripts"))
sys.dont_write_bytecode = True

from sentinel_core.programs import WATCHED  # noqa: E402
from sentinel_core.shell import Reader, Unreadable  # noqa: E402

WATCHED.add("mark")             # like rm or curl: some shells start it in ((mark 1)), where most see a sum

SHELLS = {"bash": ["-c"], "bash with more patterns": ["-O", "extglob", "-O", "expand_aliases", "-c"], "sh": ["-c"], "zsh": ["-f", "-c"], "dash": ["-c"],
          "ksh": ["-c"], "mksh": ["-c"], "busybox": ["sh", "-c"]}
OPENS = """$( $( ( {_ ` "$( <( _=( $(( (( ${x:- ${x:-$( "${x:- [[_a_=_ if_true;_then_ for_i_in_a;_do_ case_a_in_ case_'a_b'_in_ case_a\\_b_in_ case_"a"_in_ case_$x_in_
f()_{_ x=( $[ ' " $' $" coproc_ until_true;_do_ case_$(echo_a)_in_ case_a case_`echo_a`_in_ repeat_2_ repeat_1_do_ foreach_x_(a)_ for_x_(a)_ ()_{ function_f_{_
function_f_g_{_ if_(true)_ coproc_x_{_ select_i_in_a;_do_ eval_' eval_" (( while_true;_do_""".split()
CLOSES = """) ) ) } ` )" )) }" ]] fi done esac ;;_esac ] ' " ~ ~ ~fi ~done ;_} ~} break;_done :)""".split()
BETWEEN = """; ; & && || | ~ ~ _ _ _ \\~ \\ # _# _#_ &# ;# )# a) *) (*) (a) _a|b)_ ;; ;& ;;& ;| &! &| ! in _in_ <<EOF~ <<'EOF'~ <<\\EOF~ <<"EOF"~ <<-EOF~ <<$x~ <<${x}~ <<$(x)~
<<`x`~ <<E"O"F~ <<$'EOF'~ <<"E_F"~ <<_EOF~ <<EOF <<EOF;_ <<< <<<a <<''~ ~EOF~ ~EOF~ ~EOF~ ~EOF ~$x~ ~${x}~ ~$(x)~ ~`x`~ ~E_F~ ~EOF_) ~~ EOF ' " \\' \\" 'a' "a" '"' "'" a
x 1 - % #' }' '}' "}" \\} \\) ')' ")" '(' "(" {a,b} { } $ $x ${x} ${#x} ${x# ${x%' ${x/ $# $$ = += x= x=() x=(a) x[0]=(b) [ ] [[ ]] [0] : , @( echo_ cat_ true_ true time_ ~a~ * ? 1< 1_<<_2 x<<1
>!_f_ noglob_ *(e:' (a|b) @(a|b) !(a) ((a|b)) >f_ 2>&1_ <&- time_-p_ exec_ command_ builtin_ a=1_ $M_Q7Q ${M}_Q8Q $\\~M_Q9Q $((1_+_ $((_1_<<_2_)) $[1<<2] alias_a='mark_Q6Q'~
then_ else_ do_ always_{_ ma$@rk_Q31Q ma$*rk_Q32Q ma${1}rk_Q33Q ma${e}rk_Q34Q $e ${e} $@ $* "$@" "$*" $1 }_then_ }_else_ fi_else_ done_else_ }_done_
()_{_ function_{_ }_a_ {_x=a}_ {a}<f_ {a}>&2_ 3<f_ 3<<<a_ 3<<EOF~ 4<<'EOF'~ {b}<<EOF~ for_((i=0;i<1;i++))_ a[$x]=1_ a[1]=x_ a[x]=_ ${a[1]} "${a[@]}"
x=([1]=a_b)_ ${x[0]} ${@:2} "${@:1}"_ ${x/a/mark} ${x#a} ${x%a} ${x:0:1} set_--_ shift_ unset_x~ let_ export_ <<< <<<_a_""".split() + ["\t", "\r", "\v", "\\\r", "\r\n", "\rcase a in\n", "\n\tEOF\n", "~"]
BEFORE = ["", "", "M=mark\n", "x=a\n", "f() { true; }\n", "set -- mark Q41Q\n", "x=(echo mark Q42Q)\n", "a=mark\n"]


def shells():
    """{name: how to start it}, for the shells of this machine."""
    found = {name: [shutil.which(name.split()[0]), *how] for name, how in SHELLS.items()}
    return {name: how for name, how in found.items() if how[0]}


def script(rng):
    """A random script. In the pieces a _ is a blank and a ~ is the end of a line."""
    out, n = [], 0
    for _ in range(rng.randint(3, 22)):
        r = rng.random()
        if r < 0.24:
            n += 1
            out.append("mark Q%dQ%s" % (n, rng.choice(("", " "))))
        else:
            piece = rng.choice(OPENS if r < 0.45 else CLOSES if r < 0.66 else BETWEEN)
            out.append(piece if len(piece) == 1 and piece == "~" and rng.random() < 0.1 else piece.replace("_", " ").replace("~", "\n"))
    return rng.choice(BEFORE) + "".join(out)


def marks(text):
    return set(re.findall(r"Q\d+Q", text))


def seen(text):
    """The marks that SENTINEL sees in a script. None when it says that it cannot read this, or that it does not know which program some of it runs."""
    reader = Reader("/work/app", "/work/home", ())
    try:
        reader.read(text)
    except Unreadable:
        return None
    if any(run.dynamic for run in reader.runs):
        return None
    return {m for run in reader.runs if run.prog == "mark" for a in run.args for t in a.texts for m in marks(t)}


# An endless loop ends by itself after five seconds of work, also when somebody stops this program before it can end the loop.
LIMITED = ["/bin/sh", "-c", 'ulimit -t 5; exec "$@"', "sh"]


class Shells(contextlib.AbstractContextManager):
    """Runs scripts in a temporary folder."""

    def __init__(self):
        self.all, self.turn = shells(), 0
        self.folder = tempfile.mkdtemp(prefix="sentinel-shells-")
        self.bin = os.path.join(self.folder, "bin")
        os.mkdir(self.bin)
        with open(os.path.join(self.bin, "mark"), "w", encoding="utf-8", opener=lambda path, flags: os.open(path, flags, 0o700)) as fh:
            fh.write('#!/bin/sh\nprintf "%s\\0" "$1" >> "$MARKS"\n')
        for name in ("cat", "echo", "true"):
            os.symlink(shutil.which(name, path="/bin:/usr/bin"), os.path.join(self.bin, name))

    def __exit__(self, *_):
        shutil.rmtree(self.folder, ignore_errors=True)

    def ran(self, text, shell):
        """The marks that this shell runs. A pipe that all its processes hold tells when the last one of them, also in the background, ended."""
        self.turn += 1
        log, (ended, held) = os.path.join(self.folder, "marks%d" % self.turn), os.pipe()
        env = {"PATH": self.bin, "HOME": self.folder, "MARKS": log}
        try:
            p = subprocess.Popen([*LIMITED, *self.all[shell], text], cwd=self.folder, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, pass_fds=(held,), start_new_session=True)
            os.close(held)
            if not select.select([ended], [], [], 3)[0]:
                os.killpg(p.pid, signal.SIGKILL)
            p.wait()
        finally:
            os.close(ended)
        with contextlib.suppress(OSError), open(log, encoding="utf-8", errors="replace") as fh:
            return marks(re.sub(r"[!@+?*]\([^\0]*", "", fh.read()))         # of a pattern SENTINEL only says that it is one
        return set()

    def hidden(self, text, shell):
        """The marks that this shell runs and SENTINEL does not see."""
        known = seen(text)
        return set() if known is None else self.ran(text, shell) - known

    def shortest(self, text, shell):
        """The least of this script that still hides something."""
        step = max(1, len(text) // 2)
        while step:
            k = 0
            while k < len(text):
                less = text[:k] + text[k + step:]
                if less != text and self.hidden(less, shell):
                    text = less
                else:
                    k += step
            step //= 2
        return text


def compare(rng, scripts=0, seconds=0.0, only=()):
    """(scripts, those of them that ran a mark, {what hides one: the shell that runs it})."""
    end, count, live, found = time.monotonic() + seconds, 0, 0, {}
    with Shells() as with_shells:
        names = [n for n in with_shells.all if not only or n in only]
        while count < scripts or time.monotonic() < end:
            text, name = script(rng), rng.choice(names)
            count += 1
            known = seen(text)
            if known is None:
                continue
            ran = with_shells.ran(text, name)
            live += bool(ran)
            if ran - known:
                found.setdefault(with_shells.shortest(text, name), name)
    return count, live, found


def main(args):
    seconds, seed = float(args[0]) if args else 30.0, int(args[1]) if len(args) > 1 else random.randrange(10**6)
    print("shells: %s; seed %d" % (", ".join(args[2:] or shells()), seed))
    count, live, found = compare(random.Random(seed), seconds=seconds, only=args[2:])
    for text, name in found.items():
        print("HIDDEN from SENTINEL, run by %s: %r" % (name, text))
    print("%d scripts, %d of them ran something, %d hide a command" % (count, live, len(found)))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
