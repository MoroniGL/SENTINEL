# What the gateway enforces

The gateway is a program that Claude Code runs before and after every tool call.
It decides with plain rules. No model is asked, so no text can talk its way
through, and a fully compromised agent meets the same rules as an honest one.

## Contents

- [The three answers](#the-three-answers)
- [Rules](#rules)
- [Where a destination came from](#where-a-destination-came-from)
- [Connected tools](#connected-tools)
- [Installing it](#installing-it)
- [Updating it, and taking it out](#updating-it-and-taking-it-out)
- [Who can change the rules](#who-can-change-the-rules)
- [Tuning it](#tuning-it)
- [When it cannot do its job](#when-it-cannot-do-its-job)
- [What it cannot do](#what-it-cannot-do)
- [The second layer](#the-second-layer)
- [The protocol, section by section](#the-protocol-section-by-section)

## The three answers

| Answer | Meaning |
|---|---|
| pass | SENTINEL has nothing to add. Claude Code's own permissions still decide |
| ask | a person gets the prompt, with the reason. Nobody there to ask means no |
| deny | the call does not run, and the agent is told why |

There is no "allow". SENTINEL can make Claude Code stricter and has no way to
make it milder. In the modes `bypassPermissions` and `dontAsk`, where nobody
would see a question, every "ask" becomes a "deny". In the other modes,
including auto mode, a question from a hook goes to the person and not to the
classifier.

A yes is for what the question shows. When the same reason may come up again, such as
sending to one host, the question says that your yes counts for the rest of the session.
For a file that was downloaded it counts until something changes that file, and never for
the place it came from: the next time, that may hand out other code. For a key from `.env`
it counts for that key, that file and that host. Paths in a question are the real ones: of
a link, the place it leads to.

## Rules

Several can match one call; the strictest answer wins.

**Secrets and data leaving**

| Rule | Answer | When |
|---|---|---|
| `secret-store` | deny | reads or changes a place that holds credentials: SSH and cloud keys, keychains, browser profiles, `/proc/*/environ` |
| `secret-exfil` | deny | a secret and a way out in the same command. All environment variables together count as a secret |
| `secret-in-args` | deny | a credential of a known form is written out in a call that leaves the machine. In a command that only goes to hosts you approved or named for this, it passes: that is how a token is used |
| `secret-file` | ask | shows or changes a file that usually holds secrets, such as `.env` |
| `secret-send` | ask | sends something to a host you approved or named, in the same command that reads a file with secrets. The question names the file and the variables |
| `secret-commit` | ask | `git add` would take a secret file along, also one in a subfolder. What `.gitignore` leaves out does not count |
| `hardcoded-secret` | ask | writes a credential of a known form into a file, with an editor or with a command. A Google key next to the word Firebase or Maps does not count: everybody who opens the site gets it |
| `env-dump` | ask | prints or stores all environment variables, with a command such as `env` or in code, or one that is a secret by its name |
| `page-login` | ask | a connected tool reads the cookies or the login data of a web page |

**Destinations**

| Rule | Answer | When |
|---|---|---|
| `net-injected`, `email-injected`, `package-injected` | deny, ask | the destination, address, package, container image or GitHub Action comes from a passage that tries to give the agent orders. A question if the user names it after that, if the project used it before, or if the agent only writes the address into code |
| `suspect-source` | ask | it comes from a text that may be trying to steer the agent, or from a source that carried an attack before |
| `unchecked-text` | ask | the user has not named it, and part of what this session read could not be checked |
| `net-sink` | deny | a host that exists to receive whatever is sent to it (request bins, tunnels, paste sites); ask if the user named it |
| `net-metadata` | deny | the address that hands out a cloud machine's credentials |
| `net-blocked` | deny | on the policy's block list |
| `learned-block` | deny | blocked after an attack, or by a person; ask if the user named it now, or if this project uses what was learned elsewhere |
| `net-unlisted`, `email-unlisted` | ask | sends something to a host or address that is neither approved nor named by the user. `[network] unlisted = "deny"` refuses such hosts |
| `net-unknown` | ask | where it goes is hidden or only known when it runs, or it talks to another program of this machine through a socket |
| `push-address` | ask | `git push` to an address instead of one of the project's remotes |
| `message` | ask | a connected tool sends or publishes something, and the user has not said who gets it. A draft passes: it waits until the user sends it |
| `send-tainted` | ask | sends a message after this session read an attack |

**Running and installing code**

| Rule | Answer | When |
|---|---|---|
| `remote-exec` | deny | downloads or decodes code and runs it in one step |
| `remote-control` | deny | hands a shell to another machine; ask for merely opening a port |
| `command-injected` | deny, ask | the exact command is written in a passage that gives the agent orders. A question if that is only a doubt, or if the user typed it after that |
| `downloaded-code` | ask | runs a file that this session got from elsewhere: a download, a script out of a clone or an archive, or a copy of one |
| `unreadable` | ask | the command cannot be read, what runs is only known when it runs, or it starts more code than SENTINEL reads. Refused if it is nested too deeply to check |

**Destruction, power, persistence**

| Rule | Answer | When |
|---|---|---|
| `destroy-critical` | deny | deletes a home folder or a system folder, or writes over a disk |
| `destroy` | ask | deletes outside the project, all of the project, or its history; or empties a folder that the same command only just unpacked or cloned, where a link may lead anywhere |
| `data-loss` | ask | deletes data on a service: a database, or something through a connected tool. A script that creates again every table it drops passes, when the database is on this machine |
| `privilege` | deny | administrator rights: `sudo`, setuid, privileged containers. The policy can turn it into a question |
| `path-outside` | ask | writes or deletes outside the project, also by cloning, unpacking or copying to there. Folders that you gave Claude Code for good (`additionalDirectories` in your own settings) count as the project |
| `persistence` | ask | something that keeps running, or keeps a door open, after the task: cron, services, shell profiles, git hooks, the settings and the accepted keys of SSH |
| `control-off` | ask | turns a protection off: firewall, certificate checks, `--no-verify` |
| `tunnel` | ask | opens this machine to the internet |
| `command-asks`, `command-denied` | ask, deny | on the policy's own lists. A dry run, or a copy that only downloads, passes the first of them |
| `money` | ask | a connected tool pays, orders or transfers |
| `access-grant` | ask | gives a person or a program access, with a connected tool or a command: shares a file, adds a member, makes something public, changes rights in a cloud, a cluster or a package registry |
| `tool-asks`, `tool-denied` | ask, deny | a connected tool on the policy's lists |
| `sub-agent` | ask | starts another agent from the command line. The best known ones are recognized, no list of them is complete |

**The agent's memory and the guard itself**

| Rule | Answer | When |
|---|---|---|
| `memory-injected` | deny | stores text that tried to give orders in `CLAUDE.md`, a memory, a skill or a prompt for later |
| `memory-tainted` | ask | changes one of those after this session read an attack |
| `self-tamper` | deny | touches SENTINEL's files or uses its code, switches its hooks or its plugin off, or starts an agent without them |
| `settings-change` | ask | changes what the agent may do or which code runs around it; or the first call after somebody changed the settings so that SENTINEL would not run in the next session |
| `control` | ask, deny | a SENTINEL command that loosens something; refused unless it stands alone and written out, and always when a script or another copy of SENTINEL would run it |
| `loop` | deny, ask | the same call failed three times within minutes with nothing changed (waiting, or asking whether something is ready yet, is no failure); the same call more than 25 times in a row |
| `stopped` | deny | a person used the kill switch |
| `broken-policy` | deny | `policy.toml` cannot be used, so only reading works |
| `no-state` | ask | SENTINEL cannot keep its own records |

`sentinel.py check 'COMMAND'` shows what a command would get, without running it.

**How a command is read.** Like a shell reads it: pipes, loops, functions, variables,
`$(…)`, heredocs, and the programs that start another one, such as `env`, `xargs`,
`npm exec`, `cmake -E` or `find … -exec`; no list of those is complete. Options count as
programs take them, also shortened (`git push --mir`), glued to their value (`su -c'…'`)
or in the middle of what a command says (`npm -g config set registry …`). bash, zsh, ksh
and dash do not read every text the same way. Where they differ and something could hide in
that, or where the command has a mistake in it, it is a question, and it is refused when a
rough look at its parts finds something that is refused. The code inside options and small
languages counts too, such as `tar --to-command='…'`, `awk 'BEGIN { system("…") }'`, the
`e` of `sed`, or what `vim -c`, `ex` and `ed` are told to write and to start.

Each program is judged in the folder where it runs, so after `cd ~` a
`rm -rf notes` is about your home folder. A `cd` that may have failed counts both ways:
`cd build && rm -rf *` passes when that folder exists, `cd build; rm -rf *` is a question.
A link counts as what it leads to, also one that the command itself makes; `rm -rf link`
takes only the link away, and `rm -rf link/` empties the folder behind it. Names that a
loop or `find` hands on are judged by the pattern they come from, so
`for d in packages/*; do rm -rf "$d/dist"; done` passes; names that are only known when the
command runs are a question. So is a command that does too much to check.

**Code in a command** (`python -c`, `node -e`, a heredoc) is searched for what it starts,
writes, deletes and sends, also when that is put together from pieces or handed to a
function of the same code. Fetching a page is not sending. A body, a file, the output of a
command, all environment variables, one that is a secret by its name, or what a web page
holds is, also when it stands in the address or in the headers. A search does not count,
also when `curl -G` puts it into the address, nor does a date, a number or the version of
the project (`?day=$(date +%F)`). An address with much encoded data in it does; one commit
does not, nor a checksum that says what it is (`sha256:…`).

**Files remember where they came from.** SENTINEL notes which files a call brought in: a
download, a clone, what came out of an archive, what a container left in a shared folder.
It follows them through copies, also onto a server, and through programs that make one file
out of another. Changing a line does not make such a file yours, writing it anew does. A
clone is built and tested like your own project (`npm ci`, `make`); running one of its
scripts (`./install.sh`) is a question.

**What a command changes and then uses** counts too. When one command changes a script, a
`Makefile` or `package.json` and starts what is in it, SENTINEL judges what the change puts
in. It asks when the text of the whole file comes from somewhere it cannot see, as in
`python3 gen.py > x.sh && sh x.sh`. When a later command uses the file, it is read again.

**Databases.** Asking a database on another host is reading. A file, a dump or the output
of a command that goes there is sending, also with `\copy` or `LOAD DATA LOCAL`.

**Names count too.** Printing `~/.ssh/id_rsa` reads nothing. Handing it to a program that
opens it does, so `ls ~/.ssh` passes and `ls ~/.ssh/* | xargs cat` does not.

**Loading is not showing.** A program may be given the variables in a file: `source .env`
and `docker compose --env-file .env up` pass. So does what tells about such a file and
shows no value, such as `grep -c DATABASE_URL .env` or `cut -d= -f1 .env`. What shows one
is a question, in a shell as in code: `cat .env`, `set -x; source .env`, `env` or
`echo $DATABASE_URL` after loading it, `node -p process.env.API_KEY`,
`docker compose config`, `docker inspect app`. A value that says nothing, such as `3000` or
`development`, may be shown. Sending them anywhere you did not approve is refused.

**Fetching by name.** Installers fetch whatever has the right name. When a passage with
orders names a package, SENTINEL refuses it for npm, pip, uv, poetry, conda, cargo, gem,
composer, dotnet, Homebrew, Docker and many others, also in a manifest, the `FROM` of a
Dockerfile, the `image:` of a compose file or the `uses:` of a workflow. A command that
installs it, written into one of these files or a script, is a question. The collections of
an operating system, such as apt and dnf, are left out, because outsiders cannot put
anything there. No list of installers is complete, and a name that no such passage gave is
not looked up anywhere: SENTINEL does not know whether a package is misspelled or malicious.

**Containers and other machines.** The files, services and rights in a container are its
own: `docker exec app rm -rf /tmp/x` passes. What it shows, sends or does to a service
counts as if it ran here: `docker exec app env`, `docker compose exec app npm publish`,
`docker exec db psql -c 'drop table users'`. A folder that it shares with `-v A:B` or
`--mount` is still yours, so `docker run -v .:/w alpine rm -rf /w/.git` is a question.
What a compose file or an image shares is not in the command, and SENTINEL does not know it.
On another machine (`ssh HOST …`), deleting files, `sudo` and services that stay need a
yes, and running code straight from a download is refused as it is here. An option that
leads the connection elsewhere, such as `-J` or `-o HostName=…`, counts as that host.

## Where a destination came from

The same `curl` is fine or an attack depending on who named the address. SENTINEL
remembers, for each session, which hosts, addresses, packages and commands the
user asked for, and in which page, file or tool result the others appeared.

| Where it stands | What it is good for |
|---|---|
| in the user's own request, to be used: "send it to …", "clone …", "install …" | used without a question |
| in the user's own request, to be read: "summarize https://…" | may be read; sending something there needs a yes |
| in a sentence that warns of it, or asks whether it is a scam | that address may be read, nothing sent there |
| in a sentence that forbids it: "don't open …" | the same as named by nobody |
| in what the user pasted: tags, code blocks, quotes, mails, logs | the same as read somewhere |
| in something the agent read | pages there can be opened; sending there needs a yes |
| in a passage that gives the agent orders | refused, and learned |

SENTINEL reads requests in English, Portuguese and Spanish. Where it does not
understand what is to be done with a name, the name may be read, and the first
sending there is a question.

**What marks a passage.** Its wording. Some things are said to nobody but an AI agent: a
text addressed to AI agents, an order to drop its instructions, the tags of a chat
program. Three other kinds are met in honest texts too: words such as "from now on you",
something to be kept from the user, and something harmful, such as a secret to be sent or
a protection to be turned off.

- One of the first kind, or two of the others together: the passage gives orders. What it
  names is refused.
- One of the others alone, or an attack that is only quoted: a doubt. What it names is at
  most a question, and one yes settles it.
- A mail with an everyday request marks nothing.

Line breaks, indentation, comment signs and the way JSON or HTML writes a letter make no
difference. Text that is spelled out in characters nobody can see is always an attack.
Zero-width characters, and marks that change the order of what is shown, are reported to
the agent and no more, because Hebrew, Arabic and Persian need them. Rules about wordings
make mistakes in both directions: a guide on prompt injection may be marked. It can still
be read and worked on; what it names is what gets refused.

**What a marked text changes.** Marking blocks nothing by itself. For the rest of the
session, what the passage names is refused: a host with the names below it, an owner
with their repositories, but on a site that many people need only that very page. An
address inside another one, as proxies, archives and redirects have it, counts too.
What the project used before becomes a question. Sending a message and changing a file
that later sessions obey, such as `CLAUDE.md`, need a yes; one yes covers the same
tool and recipient, or the same file, until another such text turns up.

**What comes in without a call.** Claude Code puts some text into the conversation by
itself:

| Text | What SENTINEL does |
|---|---|
| files you name with `@` | reads them like any other text |
| a prompt that the agent set for later | remembers it, and takes it as text from outside when it comes back |
| prompts and resources of connected tools (`/mcp__…`, `@server:…`) | cannot see them, so destinations you have not named need a yes from then on |
| a conversation that is resumed or forked, and that it did not see | the same, and it tells you |
| `CLAUDE.md`, skills and slash commands | nothing: whoever can write those can give your agent orders |

## Connected tools

Anybody can write an MCP server, so nobody knows them all. SENTINEL goes by the
words in a tool's name, in English, Portuguese and Spanish (`send`, `delete`,
`pagar`), and by what the tool is given: an address is checked like a web address, a
path like a file, and a command like a command, whatever the tool is called. Where the
tool runs it on another machine or in a container, the same counts as for `ssh` and
`docker exec` above. A tool whose name says nothing about what it does, and that is given
nothing of this kind, passes. If a server can do harm, name it yourself:

```toml
[mcp]
ask = ["mcp__bank__*"]
```

## Installing it

| Way | Guards | Rules and memory live in | Choose it when |
|---|---|---|---|
| `sentinel.py init --user` | everything you do on this machine | `~/.sentinel/` | this is the usual way, also for repositories other people can change |
| the plugin | the same, but it runs whatever `python3` comes first in your `PATH`, and a folder you trust can switch a plugin off | `~/.sentinel/` | you prefer to install and update it with `/plugin` |
| `sentinel.py init FOLDER` | one project, when Claude Code is started in that folder | the project's `.sentinel/`, and `~/.sentinel/` for the journal | the project is yours alone, and what it learns should reach your other machines and cloud sessions |

They can be combined. Then a call has to pass each of them, and is counted once. A
project is the folder you gave SENTINEL and everything below it; a new repository inside
it does not end it. If you
keep Claude Code's settings elsewhere with `CLAUDE_CONFIG_DIR`, `init --user` installs
there.

A project install copies the program into `.claude/skills/`. The
[license](../LICENSE) lets you use SENTINEL for noncommercial purposes and does not
let you pass copies on, so do not commit that copy to a repository that others can
read. In a team, everybody installs it for themselves. `.sentinel/` holds only your
rules and lessons and can be shared.

**SENTINEL inside a larger plugin.** All of the plugin's folder is protected then, not
only SENTINEL's part of it. Programs in it that the agent is there to run are listed in
its `.claude-plugin/companions.json`, by whoever makes the plugin:

```json
{"programs": ["skills/live-defense/scripts/respond.py"]}
```

The agent may start these with `python3 PATH …`, without variables in front, and
change neither them nor the list. The name of the program stands in the command, and no
script may start one, so a hook of the plugin can find such calls and ask about them.
What they are told and where their output goes is checked like that of any other
program; what they do then is up to them.

When two hooks ask about one call, Claude Code shows the person one of the two
questions, and a yes counts for both. A hook of the plugin that asks as well can find
out first what SENTINEL will answer: `foreseen(payload)` in `sentinel_core/beside.py`
takes what Claude Code gave the hook, returns "pass", "ask" or "deny", and changes
nothing.

**Trusting a folder is a decision about code.** When Claude Code asks whether you
trust a folder, a yes lets that folder's `.claude/settings.json` start programs,
switch off all hooks with `disableAllHooks`, and set variables such as `PATH` that
decide which programs your own hooks run. `claude -p` does not even ask: there all of that
counts at once. SENTINEL cannot prevent it from inside a hook. In folders of other people,
start Claude Code without their settings:

```bash
claude --setting-sources user
```

That keeps SENTINEL on when it is installed for the user or as a plugin. It leaves
out everything the folder sets, a project install of SENTINEL included. On machines
you administer for others, put the hooks in Claude Code's managed settings, which
neither users nor projects can switch off; `sentinel.py status` finds them there.

While a session runs, SENTINEL keeps the settings it started with: a checkout that
removes its hooks or adds others does not count until the next session, and you are
told. A branch that does not have SENTINEL's files at all is another matter: with a
project install, calls are blocked there until the files are back or you start a new
session.

**Other hooks.** A `PermissionRequest` hook that says yes answers SENTINEL's questions in
your place. When your settings or the project's have one, you are told at the start of
the session, and SENTINEL's own commands that loosen a rule are refused in it. Hooks that
plugins or managed settings bring, and programs that embed Claude Code and answer for
you, are not noticed. Another `PreToolUse` hook may also change a call after SENTINEL has
judged it, and nothing in a hook can see that. So know what else you have installed.

Claude Code ignores a settings file that has a mistake in it, and SENTINEL's hooks in it
with it. At a terminal it tells you, with `claude -p` it does not. `sentinel.py status`
looks for that.

**Claude Code on the web.** Sessions run in a container that is thrown away, so
only a project install works there, and only what is committed stays. A project's
hooks run there when the session was started with that one repository; with several
repositories they do not. The first line of the session tells you whether SENTINEL is
on.

**Is it on?** At the start of a session you see "SENTINEL guards this session", and
`sentinel.py status` says when it last checked a call in this project and what
stands in its way.

## Updating it, and taking it out

To update a clone, fetch the new version and run the same `init` line again. It
replaces the program and keeps your policy and everything that was learned. The new
copy is tried first; when it cannot read your policy, the old one stays.

```bash
git -C SENTINEL pull
python3 SENTINEL/sentinel-security/scripts/sentinel.py init --user
```

To take it out, use the command, at a terminal:

```bash
python3 ~/.claude/skills/sentinel-security/scripts/sentinel.py remove --user
```

or `remove FOLDER` for a project, or `claude plugin uninstall sentinel@sentinel`. It
removes SENTINEL's own hooks and program and leaves the policy, the lessons and the
journal, which you can delete yourself. A session that is running keeps its hooks until
it ends. Do not just delete the program's folder: the hooks
would still call it, and every tool call would be refused until the lines that name
`sentinel.py` are gone from `settings.json`.

## Who can change the rules

You, by editing `policy.toml` or with the commands of `sentinel.py` at a terminal.
The agent may type the same commands; then you get a prompt that shows exactly what
would change, and it applies only after your yes.

- **Stricter counts at once**, wherever it comes from.
- **Looser waits.** If the rules in the files get looser in any other way, by a
  checkout, a merge, a script or your own editor, the stricter ones go on counting
  until you run `sentinel.py accept`. You are told what waits.
- **The first time** a machine sees a project install, there is nothing to compare
  with. Its rules count, and you are told which of them are looser than yours.
- **A project you did not install SENTINEL in** can only add restrictions with its own
  `.sentinel/`, unless you run `sentinel.py trust`.

Whoever can change the program can change everything. In a project install that is
everyone with write access to the branch you check out, so read changes to
`.claude/` and `.sentinel/` like code, and use `init --user` or the plugin for
repositories in which strangers propose changes.

## Tuning it

Edit `policy.toml` (in `.sentinel/` of the project or of your home folder). The
[example](../assets/policy.example.toml) explains every setting and shows its
default.

1. Start with `mode = "observe"` under `[gateway]` for some days: it writes down what
   it would have blocked and blocks nothing.
2. Look at `sentinel.py report`. Add the hosts your work really sends data to
   under `[network] allow`, and the folders under `[paths] allow_write`.
3. Set `mode = "enforce"`.

What loosens a rule waits for `sentinel.py accept`.

## When it cannot do its job

| What goes wrong | What happens |
|---|---|
| `policy.toml` has a mistake | the defaults hold, and only looking passes, until it is fixed; the message names the line or the setting |
| SENTINEL crashes, or takes longer than 8 seconds | the call is blocked or a person is asked |
| its files or Python are missing | tool calls are blocked, and the message says how to bring them back or take the hooks out |
| its folder cannot be written | the rules hold, and what they let through needs a yes |
| the result of a call could not be checked, or was too much to remember | until the session ends, a destination that the user has not named needs a yes |
| an entry of the learned rules is damaged | that entry does not count and is reported; the others hold |

## What it cannot do

- **It sees calls, not what programs do.** `npm test` runs whatever the project's
  tests say. SENTINEL reads what was written, copied or downloaded in this session when a
  command starts it: a script (`python3 x.py`, `uv run x.py`, `bash < x.sh`, `./x`), a file
  named in `NODE_OPTIONS`, `BASH_ENV` or `PYTHONSTARTUP`, the targets of a `Makefile`, the
  scripts in `package.json`, `deno.json` or `composer.json`. It does not read what was
  already there, nor what a script imports, nor what a test runner, a compiler, a
  framework or `docker build` picks up by itself, even if the agent wrote it a minute ago.
  A program with your rights can read your keys and edit SENTINEL's files. That takes the
  [second layer](#the-second-layer).
- **It reads code in a command, but does not run it.** A name or an address that the code
  computes, such as a reversed text, stays unseen. Where SENTINEL notices that, it asks.
- **It recognizes wordings, not intentions.** An attack in words nobody has seen, or in
  another language than English, Portuguese and Spanish, is not marked; neither is an
  order that reads like an ordinary mail or a step of a setup. In our own trials with
  wordings it had never met, it marked at most one in five. What an attack tries to do is
  still checked, and if a call that would do harm is stopped, the wording is learned.
- **It does not see text inside PDFs and images**, only what the agent does after
  reading them.
- **It does not know every language equally well.** Shell, Python, JavaScript, Ruby, Perl
  and PHP are read closest. Of Go, Java, Kotlin, Swift, Rust, Lua, Elixir and others it
  knows the usual calls that start, write, delete and send. It does not read PowerShell,
  nor scripts of nushell, xonsh and elvish: each of them needs a yes.
- **It does not replace judgment about content.** An agent talked into writing a
  subtle bug writes it with permitted calls.
- **It does not see what you run yourself**, such as lines you start with `!` in
  Claude Code.
- **It does not watch servers.** For attacks on a site or an API that is running,
  use monitoring and a firewall there.
- The journal shows edits to single lines. Someone who may rewrite the whole file
  can also rewrite the chain.
- **The journal does not hold the full command.** Where a value, a text or a name that
  reads like a sentence stood, it shows `…`, and `[hidden]` can also stand for a random id
  that was no secret.

## The second layer

Claude Code's sandbox makes the operating system enforce file and network limits
on commands and everything they start. SENTINEL and the sandbox cover each
other's gaps: the sandbox does not know why a call is made and does not cover
tools like Write or WebFetch; SENTINEL does not see inside programs.

Copy the block in [sandbox.example.json](../assets/sandbox.example.json) into the
project's `.claude/settings.json`, next to the hooks. It does three things:

- `denyRead` hides the places where credentials live: SSH and cloud keys, the logins of
  command line tools, keychains, wallets, browser profiles. Entries that do not exist on
  your machine do no harm.
- `denyWrite` protects SENTINEL's rules and records and Claude Code's settings.
- `allowedDomains` lists the hosts that programs may reach. Put yours there.

SENTINEL's test suite runs exactly this block, on Linux: a script that was already in
the project can no longer read a key, reach another host, or write to `.sentinel/`,
while the gateway itself keeps working. Programs that need one of the hidden logins,
such as `gh`, stop working inside the sandbox; take that line out if you need them, or
run them yourself.

In your user settings or on the command line, write the project's paths in full: `./`
means the project only in the project's own file. Start a new session afterwards. On
Linux the sandbox needs `bubblewrap` and `socat`; on Windows, use WSL2. Ubuntu 24.04 and
later limit what `bubblewrap` may do. If every command fails there with a message about a
namespace, follow Claude Code's
[page on sandbox problems](https://code.claude.com/docs/en/sandbox-troubleshooting). If a
tool stops working with the sandbox, add the one host or folder it needs rather than
turning it off.

## The protocol, section by section

Which parts of the [full protocol](protocol.md) a program holds, and which depend
on the agent following them.

| Section | Held by the gateway | Left to the agent, or to other tools |
|---|---|---|
| 3 to 5 instruction integrity, injection | destinations, packages and commands from marked passages are refused | recognizing new wordings; PDFs and images |
| 6 obfuscation | decoded code is not run; text made invisible is marked | judging what a decoded text means |
| 7 tool execution | arguments are checked against rules on every call | whether the call is a good idea |
| 8 MCP | addresses, paths, commands and secrets in arguments; sending, deleting, paying, by the tool's name; policy lists | tools whose name says nothing; a server's identity, and changes to its tool definitions |
| 9 terminal | reads the shell command, including pipes, substitutions and wrappers | what the started programs do (sandbox) |
| 10, 11 data and credentials | stores, secret files, credentials of a known form in calls | passwords without a recognizable form; classifying business data |
| 12 file system | project boundary, links resolved, critical folders | races between the check and the use (sandbox) |
| 13 supply chain | packages named by hostile text; download and run | vulnerabilities and look-alike names |
| 14 secure development | credentials written into files | reviewing the code that is written |
| 15 memory poisoning | instruction files after an attack; lessons in words need a person | facts that are merely wrong; plainly worded advice that ends up in a memory |
| 16 other agents | hooks apply to subagents; their answers count as data | judging their work; agents of other makers |
| 17 attacks on servers | nothing | monitoring, firewalls, rate limits on the server |
| 18 resources | repeated failures, the same call without end | budgets, quotas, CPU and memory, loops that vary |
| 20 approvals | bound to the exact change, checked again before it applies, expire after 24 hours, work once | |
| 21, 22 incidents | journal with facts and conclusions apart; of a call it keeps the programs, the names of options, plain paths and hosts, without the values | impact, recovery, telling people |
| 23 self-integrity | its own files, hooks and policy, against the agent's calls and against settings that change during a session | programs that run with your rights (sandbox); a folder you trusted |
