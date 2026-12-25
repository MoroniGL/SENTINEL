"""SENTINEL: a tool gateway for AI agents that learns from what it stops.

Modules
  common    clock, sanitizing, hashing, small parsers
 the rules and what is remembered
  policy    the rules a person wrote, loaded strictly
  records   what a learned rule may look like, checked like other input
  store     files: the learned layer, the session state, the hash-chained journal
  floor     what this machine has accepted: stricter counts at once, looser waits
  seen      what this session has read, and which of it was written for an agent
  chat      what the person asked for: to read, to use, or to leave alone
 reading a call
  shell     a shell command as the programs it would run, with the help of
            lexer, which splits it into words as the shells do, of programs, which
            knows those that start others, of sed, which reads sed's scripts, and of
            editors, which reads the commands of vi, ex and ed
  containers  which folders of this machine a container shares, and what counts
            of a program that runs there or on another machine
  flow      code that is not shell: what a value it uses was made from
  sending   and where such code sends something
  tasks     reads what make and npm run would do, in the files of a project
  edits     what a command puts into a file that is there already: sed -i, npm pkg set
  origins   which files a command writes, fetches or unpacks, and where they came from
  databases what a client of a database is told: where it connects, which files it takes
            there, and whether data is deleted
  places    paths, hosts and packages that matter
  project   what the project itself uses
  repository  a git repository, read as text: its remotes, and what `git add` takes in
  detect    secrets, text aimed at the agent, indicators, wording signatures
  outline   a call in one line for the journal, without anything secret
 deciding
  context   what a decision depends on, and what a decision is
  decide    one tool call in, one decision out: pass, ask or deny. Its rules are
            in commands (a shell command as a whole), files, network, scripts,
            inline (code in arguments), system and tools (connected tools)
 learning
  learn     turns what happened into new restrictions, notes and proposals
  problems  failures that the environment causes, from a closed list
  corpus    recorded attacks and ordinary work, replayed against the rules
 the outside
  hook      the Claude Code side: events in, answers out
  beside    for a program that comes in the same plugin: what this gateway makes of a call
  control   the commands that change the rules, and who may give them
  cli       what a person (or the agent, with a person's yes) runs
  settings  Claude Code's settings: is the gateway connected, and does it stay so
  install   puts the gateway into a project or into the user's settings, or takes it out

Three properties hold everywhere and are tested as such:
  1. The gateway only narrows. It never answers "allow".
  2. What it learns on its own can only make it stricter. Anything looser needs a
     person, whichever way it got into the files.
  3. No text from outside reaches the agent through what was learned.
"""

VERSION = "1.1.0"
