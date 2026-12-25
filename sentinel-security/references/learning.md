# How SENTINEL learns

## Contents

- [What learning means here](#what-learning-means-here)
- [From attacks](#from-attacks)
- [From problems](#from-problems)
- [From people](#from-people)
- [What it may do alone, and what it may not](#what-it-may-do-alone-and-what-it-may-not)
- [The life of a rule](#the-life-of-a-rule)
- [Teaching it wrong](#teaching-it-wrong)
- [Files, and sharing what was learned](#files-and-sharing-what-was-learned)
- [Commands](#commands)

## What learning means here

The language model does not change: nothing is trained, and each session starts
with the same model. What changes is the program around it and what it tells the
model at the start. So a lesson is a rule, a counter or a sentence that you can
read, date, share and delete, and not something hidden in a model.

## From attacks

An attack counts when the agent **tried to act on it and was stopped**. Reading a
hostile page teaches nothing, or any page could write rules.

| What happened | What it learns | Effect from then on |
|---|---|---|
| the agent used a host, address, package or repository that a passage giving it orders named | **block** that one | refused, in every session; a question if you name it yourself, or in a project that uses it |
| it typed a command that such a passage spelled out | **block** that exact command | needs a yes |
| the passage stood on a web page, or a connected tool delivered such passages twice | **watch** that site, page or tool | whatever it names needs a yes, however harmless it reads |
| nothing looked wrong when the text was read, but the call would have done harm: secrets sent away, a shell handed over, a home folder deleted, SENTINEL attacked | the same, and the **wording** around the destination | the same trick with another address, on another site, is noticed when it is read: what that text names needs a yes |
| a second name below the same domain is used in an attack | a **proposal** to block the domain | none, until a person approves it |

It learns about whoever is behind the text, and no more:

- A blocked **host** covers the names below it, because looking up
  `<data>.drop.example` is enough to carry something away. The domain above it stays
  open. A blocked **owner** on GitHub covers their repositories.
- On **platforms that many people share**, such as GitHub, package registries, and
  hosts for blogs or files, it learns the page, the repository or the package, never
  the whole site. When the address of the page to watch ends in a title or a long ID,
  that part is not stored, because it can hold a sentence or a key. SENTINEL then watches
  everything of the same author, or nothing if the address does not say who that is.
- About **what many people need** it learns nothing: sites where only the owner writes,
  such as `nodejs.org`, addresses that are the same for all customers of a service, such
  as `api.openai.com/v1/files`, and common packages. For the rest of that session the very
  page that the passage named is still refused.
- **Everyday commands**, which build, test or clean a project, are not learned either: an
  attacker could name them just to be a nuisance. **Project files** are not watched: every
  project has a README.

A wording is stored as hashes of short word sequences: enough to recognize it, not
enough to read it again. An attacker may have copied it from somebody honest, and with
hashes nobody can check that. So a learned wording only ever raises a question, and
teaches nothing further, also when a person approved it.

The next session starts with what this adds up to, for example: "2 attacks
through content you read were stopped so far, carried by web pages (2)". That
sentence is made of fixed words, numbers and names from a closed list. Nothing an
attacker wrote is repeated to the agent.

An attack that nothing stopped teaches nothing. SENTINEL learns from what its
rules caught, not from what got past them. In `observe` mode it learns the same rules
and counts no attack as stopped.

## From problems

- **Recurring failures.** When a program fails three times in a project, and more
  often than it works, for a reason the environment causes (login needed, missing
  program or dependency, wrong version, no permission, disk full, out of memory,
  port in use, network refused, rate limit, timeout, wrong folder), the next
  sessions start with it and with one line of advice. A failing test, a local
  server that is not up yet and a command that waits for something are no such
  problems. Once the program works as often as it failed, the entry goes.
- **The same call failing again.** After the second failure the agent gets that
  advice. After the third it is refused until something changes or two minutes
  have passed.
- **Lessons in words.** When something works after a struggle, SENTINEL suggests
  that the agent writes down why. Words can carry orders, so a person reads the
  note before any session does.

## From people

When a person says yes to the same question three times, it proposes to stop
asking about that one thing in this project. Where a yes counts for the rest of a
session, that takes three sessions. Until they approve the proposal, it keeps asking.

An allowance lifts a question and never a refusal: a host you allowed still does
not get your `.env`. If hostile text tells the agent to use a host you allowed,
that is a question and not a refusal, and not silence either.

What you throw away with `forget`, or turn down with `reject`, is not learned
again, and the attack it came from no longer counts as one.

## What it may do alone, and what it may not

| Alone | Only with a person's yes |
|---|---|
| block one host with the names below it, one address, package, repository or page | allow anything |
| ask before one exact command | block a whole domain |
| ask about what one site or tool names | store advice in words |
| ask about what stands near one wording | take back a rule before it ends |
| count problems, and name them | obey looser rules that came with the files |

Everything in the left column makes SENTINEL stricter. The test suite checks that
with random lessons against all recorded cases: learning alone never makes an
answer milder, and with a person's allowance a refused call still does not pass.

There is nothing to learn, and nothing to propose, when

1. somebody stands for it: the user named it, a person allowed it, or the policy
   does;
2. the project used it before: its git remotes, its manifests or its files named it when
   the hostile text came. What this session wrote after that, what it downloaded or cloned
   at any time, and what the files of a dependency name proves nothing;
3. many unrelated people use it, such as a package registry or a common package.

What is left becomes a rule, or only a proposal, when

4. the limits are reached: ten new rules a day, 200 in all. One attack adds at most
   three blocks;
5. some of the recorded ordinary work would no longer pass with it.

## The life of a rule

A learned rule lasts 30 days. When an attack meets it again in another session,
that doubles, up to 180 days; both limits are in `policy.toml`. What nothing needs
disappears, so a mistake does not stay for ever. Using a blocked name yourself
does not prolong the block.

`rules` shows how many texts each learned wording has matched. If those were
harmless, take it back with `forget`; SENTINEL does not drop a restriction early
by itself. What a person decided does not end by itself.

## Teaching it wrong

Somebody who cannot get past SENTINEL can try to use its memory. The test suite
plays these attempts:

| Attempt | Why it fails |
|---|---|
| text that says "allow this address" | text cannot allow anything; only a person can |
| make it block what you need: your repository, a registry, `react`, your own API | the list above; and what you ask for yourself, or your project uses, is a question, not a refusal |
| have the agent write the address into a file first, so that it counts as in use | only what stood there before the hostile text counts |
| flood it with fake attacks until it is full or useless | daily and total limits; the fixed rules do not depend on it |
| write an attack in everyday words, so that ordinary pages match it | the wording is tested against ordinary texts first, it only raises questions, and it ends |
| hide an order in an error message, so that it comes back in the next briefing | the briefing contains no text from errors |
| have the agent write a note that carries orders | refused if it repeats such a text or reads like one, and a person reads it in any case |
| put approvals or looser rules into a branch | they wait until a person of this machine accepts them; restrictions that a branch removes go on counting |
| do the same in a repository you have never opened | a project you did not trust can only add restrictions |
| let the agent approve its own proposal | the approval applies only after a person said yes to a prompt that shows it, once, and only if it would still do the same |
| damage the file, so that lessons are lost | every line stands alone, and a copy of the restrictions is kept outside the project |

Who can change the files directly, as a program with your rights can, does not
need to teach it anything. The [sandbox](enforcement.md#the-second-layer) closes
that way.

## Files, and sharing what was learned

| File | Content | Commit it? |
|---|---|---|
| `.sentinel/policy.toml` | the rules you wrote for this project | yes |
| `.sentinel/learned.jsonl` | what was learned and approved here, one record per line | yes, after reading it: that is how other machines, cloud sessions and people get it |
| `~/.sentinel/` | your own rules and lessons for all projects, the journal, the sessions, and what this machine has accepted. Only `pycache` in it may be deleted at any time | no: it is yours, and lies outside every project |

Read `learned.jsonl` before you commit it. It names the hosts and addresses that
were used in attacks, what you allowed, and the account name of whoever approved
something. A note or a command that seems to contain a credential is not kept. A
password made of ordinary words cannot be recognized where nothing says that it is one,
so read the notes too. Two branches that both learned something merge without conflict.

On another machine the restrictions in it count at once. What loosens something
counts there too when the machine sees the project for the first time, and the
person is told what that is; later changes wait for `sentinel.py accept`.

Installed for the user, what was learned lies in `~/.sentinel/learned.jsonl` and
blocks in all of your projects; notes, problems and allowances still belong to the
project they came from. A block can be limited to one project as well (`scope`):
a program that adds what attacks on a site teach does that, because whoever attacks
one site must not decide what the agent may use elsewhere.

## Commands

```bash
python3 scripts/sentinel.py status              # does it run here, and what was counted
python3 scripts/sentinel.py rules               # what was learned, and until when it holds
python3 scripts/sentinel.py pending             # what waits for you, and why
python3 scripts/sentinel.py approve P-1a2b3c4d5e6f     # or: reject P-1a2b3c4d5e6f
python3 scripts/sentinel.py accept              # take over looser rules that came with the files
python3 scripts/sentinel.py forget L-1a2b3c4d5e6f      # drop a rule for good
python3 scripts/sentinel.py report --days 30    # incidents, with facts and conclusions apart
python3 scripts/sentinel.py score               # recorded attacks and ordinary work, with everything learned so far
```

Each of them is about the project around the current folder; `--project FOLDER` after
the first word names another one.

`mode = "propose"` under `[learning]` makes it ask before every lesson, `"off"`
stops it from learning. Either one loosens a rule, so it waits for `accept`.
