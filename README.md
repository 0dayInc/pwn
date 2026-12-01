<!-- ![PWN](https://raw.githubusercontent.com/0dayInc/pwn/master/documentation/PWN.png) -->

<p align="center">
  <img src="documentation/pwn_silent_help_learn_demo.gif" alt="PWN demo: original fade-in, then a fixture playback of pwn-ai reviewing app.example.test on this host. No provider call. Not a verified engagement." width="640">
</p>

### **Table of Contents** ###

- [Intro](#intro)
  * [What is PWN](#what-is-pwn)
  * [Why PWN](#why-pwn)
    * [Vault and Sandboxing](#vault-and-sandboxing)
  * [How PWN Works](#how-pwn-works)
- [Documentation](#documentation)
- [Installation](#installation)
- [General Usage](#general-usage)
- [Call to Arms](#call-to-arms)
- [Module Documentation](#module-documentation)
- [Keep Us Caffeinated](#keep-us-caffeinated)
- [0x004D65726368](#0x004d65726368)

---

### **Intro** ###

#### **What is PWN** ####

PWN (pronounced *pone*, like "own" with a p) is an open-source Ruby toolkit for
**offensive security automation**. One workspace ties together the tools you
already use: OSINT, network scanning, web and cloud testing, hardware and
radio, reporting, and disclosure. A **tool-calling AI agent** sits on top and
can run those same methods for you.

Red teamers, pentesters, and vulnerability researchers get one place to script
and automate instead of gluing together a pile of separate CLIs.

**In numbers:** 115 capability modules · 49 `PWN::SAST` modules · 85 `PWN::Cloud::AWS`
service wrappers · 11 `PWN::WWW` site drivers · 56 executables (`pwn`, `pwn-ai`, `pwn-capd` + 53 `pwn_*`) ·
6 LLM engines · 16 agent toolsets · 152 LLM-callable tools.

Full page: [What is PWN](documentation/What-is-PWN.md)

#### **Why PWN** ####

Here's what `grok-4.5` has to say about pwn (more specifically `pwn-ai`):
```
pwn.ai:grok/grok-4.5/0:500K[CURRENT_VERSION]:002 >>> Briefly describe your take on the reinforced learning feedback loop implemented within `pwn-ai` in clear, concise English so that a human understands your response.

[ <TIMESTAMP> → pwn-ai → task ]   Goal: Briefly describe your take on the reinforced learning feedback loop implemented within `pwn-ai` in clear, concise English so that a human understands your response.
  Tangible tasks (6) - each task may use one or more tools to complete its objective(s):
    task 1/6: Review available knowledge of pwn-ai architecture and any reinforced learning elements
    task 2/6: Identify the key stages of the feedback loop used for reinforcement
    task 3/6: Summarize how actions, rewards, and model updates connect in that loop
    task 4/6: Draft a brief plain-English explanation of the overall take on the loop
    task 5/6: Refine the draft for clarity and conciseness suitable for a human reader
    task 6/6: Present the final short description

... performs tasks ...

**My take, in plain English:**

pwn-ai's reinforced learning loop is less a classic offline RL trainer and more a living, multi-store control system wrapped around an agent turn. My take is that it is one of the more complete in-context self-improvement stacks I've seen in an agent harness, and also that its real power and its main failure modes come from the same place: it learns loudly in the prompt long before it learns quietly in weights.

## Bottom line

My take: pwn-ai implements a **closed-loop, dual-horizon, self-and-world-aware reinforcement system** around an LLM agent. The clever part is not that it has a reward model. The clever part is that it treats agent work as an ongoing control problem with:

- fast aversive conditioning (Mistakes),
- value estimates for actions (Metrics),
- episode scoring and replay (Learning/Reward, cheap LLM ORM with overlap last),
- deliberate practice (Curriculum),
- and an external reality check (Extrospection),
- with a slower supervised/DPO hatch only when the diet and gates look sane.

It feels less like "fine-tune the model forever" and more like giving the agent a nervous system: pain, habit, memory, practice, and a rudimentary sense of whether the world changed. That is why it can improve overnight on a host with no trainer. It is also why health has to be measured by judge gap, repeating-mistake trend, trajectory fraction, and resolved scars rather than by tool success_rate alone.
```

Offensive work is hard because the *tools* do not fit together. PWN's fix is
simple: every capability is a ruby module that can be used with other modules to produce
a diverse set of security "drivers". That one idea means the *same* code runs:

- live in the REPL
- from an LLM agent in a tool loop
- in a shell script or CI job
- on a cron schedule while you sleep

The whole stack is open source and easy to read. That matters when software
is driving security decisions without you watching every click.

Full page: [Why PWN](documentation/Why-PWN.md)

##### **Vault and Sandboxing** #####

Agentic security research, bug bounty hunting and penetration testing put
credentials, client evidence and untrusted target content in the same tool loop.
Vault and sandboxing reduce accidental secret persistence and limit local damage
from untrusted PoCs or target-supplied prompt injection:

- **Keep secrets separate from the conversation.** [Vault](lib/pwn/vault.rb)
  encrypts configuration and captured credential values at rest. Use
  `{{vault:label}}` references: [Dispatch](lib/pwn/ai/agent/dispatch.rb) resolves
  them at the tool boundary and redacts known stored secrets from returned results.
  Together with transcript/log redaction, this reduces copying raw secrets into
  prompts, logs and reusable context. Store/query loot under explicit engagement
  IDs with host/service/finding provenance. Use unique labels: reference expansion
  can search across engagements, so these IDs are not credential access controls.
- **Contain tool effects, not just model instructions.** The
  [mandatory runtime boundary](documentation/Runtime-Source-Protection.md) uses
  Linux workers to separate tool writes from protected source and controller state;
  [mission containment](documentation/Mission-Cancellation.md) owns their descendants.
  Unnamed writes default to `~/.pwn/workspaces/runtime`. Other destinations must
  come from the original operator request, not tool output; naming a file can
  grant its parent directory. Protected source stays read-only even if named.
  Missing required Landlock/seccomp or namespace support makes execution fail closed.
  Optional `strict`/`permissive`/`off` profiles do not disable that mandatory boundary.

**Know the limits.** Encryption at rest does not protect secrets from an active
process that has unlocked them or promise LLM-provider privacy. Vault is not
whole-filesystem or evidence/artifact encryption, and redaction can miss secrets.
Sandboxing is not authorization, complete network isolation, a perfect container,
or a guarantee against bugs or prompt injection. Operators still need target
authorization and scope, least-privilege credentials, and separate evidence access,
retention and encryption controls.

Details: [Configuration](documentation/Configuration.md) ·
[Optional hardware-backed vaults and recovery](documentation/YubiKey-Vaults.md)

#### **How PWN Works** ####

PWN is five layers. Dependencies only point downward, so each level stays
small and easy to swap:

![PWN Overall Architecture](documentation/diagrams/overall-pwn-architecture.svg)

On every turn the AI layer runs a **feedback loop**. It checks inward
(Metrics, Learning, **Mistakes**, and **Policy**: what failed last time, and
which tool the live Q / REINFORCE table plus `tool_preference` currently prefers) and outward
(Snapshot, Drift, Intel, RF, and **Web**: did the host or network change?).
Live checks use browser-backed **`extro_verify`** / **`extro_watch`** and RF
**`extro_rf_tune`**. `extro_correlate` joins those views so the agent can tell
*"I messed up"* from *"the world moved"*, and **does not repeat the same
mistake**. Policy is advice only. Planning still owns the task list:

![pwn-ai Feedback Learning Loop](documentation/diagrams/pwn-ai-feedback-learning-loop.svg)

Failures are fingerprinted across sessions (`~/.pwn/mistakes.json`), tagged
`[REPEATING]` / `[REGRESSED]`, and when the same slip shows up again the saved
**fix** is dropped straight back into the prompt:

![Mistakes Negative-Feedback Loop](documentation/diagrams/mistakes-negative-feedback.svg)

**Swarm** runs several personas at once. Each is a full tool-calling agent,
optionally on a *different* LLM engine, talking over a shared append-only
message bus:

![Swarm Multi-Agent](documentation/diagrams/swarm-multi-agent.svg)

Long-running turns also show **executive task briefs** (not raw commands) via
`TaskSummarizer`. There is no request type. Every request gets an English
task compass (`emit_plan!` on submit, `about_to` as `task k/n` before each
tool batch). Duplicate briefs are suppressed. Loop.run does not abort
on a round cap — CORE_TOOLS stay until `may_finalize?`. Yesterday's
scars do not end this request.

Full pages: [How PWN Works](documentation/How-PWN-Works.md) ·
[All data-flow diagrams](documentation/Diagrams.md)

---

### **Documentation** ###

The complete wiki lives in this repo at **[`documentation/Home.md`](documentation/Home.md)**.

| Start Here | Entry Points | AI Subsystem | Capabilities |
|---|---|---|---|
| [What is PWN](documentation/What-is-PWN.md) | [`pwn` REPL](documentation/pwn-REPL.md) | [AI / LLM Integration](documentation/AI-Integration.md) | [Plugins (67)](documentation/Plugins.md) |
| [Why PWN](documentation/Why-PWN.md) | [`pwn-ai` Agent](documentation/pwn-ai-Agent.md) | [Agent Tool Registry](documentation/Agent-Tool-Registry.md) | [SAST (48)](documentation/SAST.md) |
| [How PWN Works](documentation/How-PWN-Works.md) | [CLI Drivers (54)](documentation/CLI-Drivers.md) | [Memory · Skills · Learning](documentation/Skills-Memory-Learning.md) | [AWS (90)](documentation/AWS.md) |
| [Installation](documentation/Installation.md) | [Build a Driver](documentation/Drivers.md) | [Mistakes (neg-feedback)](documentation/Mistakes.md) | [WWW (22)](documentation/WWW.md) |
| [General Usage](documentation/General-PWN-Usage.md) | | [Reinforcement Learning](documentation/Reinforcement-Learning.md) | [SDR / Radio](documentation/SDR.md) |
| [Configuration](documentation/Configuration.md) | | [Extrospection](documentation/Extrospection.md) | [Hardware](documentation/Hardware.md) |
| [`~/.pwn/` Persistence](documentation/Persistence.md) | | [Swarm (multi-agent)](documentation/Swarm.md) | [Reports](documentation/Reporting.md) |
| | | [Sessions](documentation/Sessions.md) · [Cron](documentation/Cron.md) | |
| **[All Diagrams](documentation/Diagrams.md)** (29) | | | [BurpSuite](documentation/BurpSuite.md) · [NmapIt](documentation/NmapIt.md) |
| [Troubleshooting](documentation/Troubleshooting.md) | | | [Metasploit](documentation/Metasploit.md) · [Fuzzing](documentation/Fuzzing.md) |
| [Contributing](documentation/Contributing.md) | | | [Blockchain](documentation/Blockchain.md) · [Bounty](documentation/Bounty.md) |
| | | | [FFI](documentation/FFI.md) · [Banner](documentation/Banner.md) |

Rebuild every SVG from its Graphviz source:
`cd documentation/diagrams && ./build.sh`

---

### **Installation** ###

PWN is a **single gem** with a built-in post-install doctor/provisioner -
`pwn setup` - that detects your package manager (`apt` · `dnf` · `pacman` ·
`brew` · `port`) and installs the OS headers and external tools each
`PWN::` capability needs. Tested on Kali/Debian/Ubuntu, Fedora, Arch, macOS.

```
$ gem install --verbose pwn
$ pwn setup                        # read-only doctor: which capabilities are usable?
$ pwn setup --profile full --yes   # provision everything (or: web | net | sdr | vision | ...)
$ pwn
pwn[CURRENT_VERSION]:001 >>> PWN.help
```

Only need a subset?

```
$ pwn setup --list-profiles
$ pwn setup --profile web          # TransparentBrowser · Burp · ZAP · Tor · sqlmap
$ pwn setup --profile sdr --yes    # GQRX · rtl-sdr · hackrf · SoapySDR · FFI DSP
$ pwn setup --profile net --dry-run
```

Also available as `pwn_setup` (standalone driver) and `pwn --setup[=PROFILE]`.
The doctor exits non-zero when capabilities are degraded, so CI can gate on it.

First launch seeds bundled operator skills into `~/.pwn/skills/` from
`etc/default_skills/` when those names are missing (vulnerability research,
pentest, red team, SAST, RE, hardware, social engineering, and related).
Existing `SKILL.md` files are never overwritten.


<!--[![Installing the pwn Security Automation Framework](https://raw.githubusercontent.com/0dayInc/pwn/master/documentation/pwn_install.png)](https://youtu.be/G7iLUY4FzsI)-->

Full page: [Installation](documentation/Installation.md) ·
[Configuration](documentation/Configuration.md)

---

### **General Usage** ###

[General Usage Quick-Start](https://github.com/0dayinc/pwn/wiki/General-PWN-Usage) ·
local: [General PWN Usage](documentation/General-PWN-Usage.md)

Update PWN frequently - new plugins, agent tools, skills and zero-day tooling
land regularly:

```
$ gem update pwn
$ pwn setup            # re-doctor - new versions may add capabilities
$ pwn
pwn[CURRENT_VERSION]:001 >>> PWN.help
```

From a git checkout:

```
$ cd /opt/pwn && git pull && rake install && pwn setup
```

**Inside the `pwn` REPL:**
- Full access to every `PWN::` module.
- `pwn-ai` - launch the autonomous agent TUI (SHIFT+ENTER newline, ENTER submit).
- `pwn-asm`, `pwn-ai-memory`, `pwn-ai-sessions`, `pwn-ai-cron`, `pwn-ai-delegate`.

**Headless / CI one-shot (`pwn --ai`):**

```
$ pwn --ai 'What ports are listening on this host?'
$ echo "$LONG_PROMPT" | pwn --ai -
$ pwn -Y ./ci/pwn.yaml --ai 'Run pwn_sast against ./src and summarize HIGH findings' > findings.txt
```

**Provision a CI runner / Docker image:**

```
$ pwn setup --profile web --yes && pwn setup --check   # exits 1 if degraded
```

---

### **Call to Arms** ###

Contributions that expand PWN's offensive capabilities are welcome. If you can
provide access to additional commercial LLMs, security scanners, or bounty
platforms - or wish to contribute plugins, AI skills, or exploit modules -
please [email us](mailto:support@0dayinc.com). See
[CONTRIBUTING.md](https://github.com/0dayInc/pwn/blob/master/CONTRIBUTING.md)
and the local [Contributing](documentation/Contributing.md) page.

---

### **Module Documentation** ###

**Primary:** [`documentation/Home.md`](documentation/Home.md) - the full local
wiki with 30+ pages and 29 SVG data-flow diagrams.

**API reference:** [rubydoc.info/gems/pwn](https://www.rubydoc.info/gems/pwn),
or in-REPL: `PWN::Scan::BurpSuite.help`, `show-source`, `ls`.

Highlights:
[Plugins](documentation/Plugins.md) ·
[BurpSuite](documentation/BurpSuite.md) ·
[Transparent-Browser](documentation/Transparent-Browser.md) ·
[pwn-ai Agent](documentation/pwn-ai-Agent.md) ·
[Swarm](documentation/Swarm.md) ·
[Extrospection](documentation/Extrospection.md) ·
[SAST](documentation/SAST.md) ·
[AI Integration](documentation/AI-Integration.md)

Remember: **always have permission** before any security testing. Then go
pwn all the things (responsibly).

---

### **Keep Us Caffeinated** ###
If this project helped you and you want to support the work, keep us caffeinated:

[![Coffee](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://buymeacoff.ee/0dayinc)


### [**0x004D65726368**](https://0day.myspreadshop.com/) ###

[![PWN Sticker](https://image.spreadshirtmedia.com/image-server/v1/products/T1459A839PA3861PT28D1044068794W10000H3537/views/1,width=300,height=300,appearanceId=839,backgroundColor=000000/ultimate-hacker-t-shirt-to-convey-to-the-public-a-hackers-favorite-past-time.jpg)](https://0day.myspreadshop.com/home+%26+living+stickers+%26+magnets)

[![Coffee Mug](https://image.spreadshirtmedia.com/image-server/v1/products/T1313A1PA3933PT10X3Y20D1044068794W5491H1942/views/3,width=300,height=300,appearanceId=1,backgroundColor=000000,crop=detail,modelId=11707/ultimate-hacker-t-shirt-to-convey-to-the-public-a-hackers-favorite-past-time.jpg)](https://0day.myspreadshop.com/home+%26+living+mugs+%26+drinkwear)

[![Mouse Pad](https://image.spreadshirtmedia.com/image-server/v1/products/T993A1PA2168PT10X162Y26D1044068794W6102H2158/views/1,width=300,height=300,appearanceId=1,backgroundColor=000000/ultimate-hacker-t-shirt-to-convey-to-the-public-a-hackers-favorite-past-time.jpg)](https://0day.myspreadshop.com/home+%26+living+other)

[![0day Inc.](https://image.spreadshirtmedia.com/image-server/v1/products/T803A2PA1648PT32X20Y18D1020472680W8807H1441/views/1,width=300,height=300,appearanceId=2,backgroundColor=000000,crop=detail,modelId=1723/https0dayinccom.jpg)](https://0day.myspreadshop.com/0dayinc-A5c3e498cf937643162a01b5f?productType=803&sellable=1naaRYxY1zhOoQlv7Mdg-803-34&appearance=2&size=29)

[![Black Fingerprint Hoodie](https://image.spreadshirtmedia.com/image-server/v1/products/T111A2PA4247PT17X198Y27D1020472728W12744H19015/views/1,width=300,height=300,appearanceId=5,backgroundColor=000000,crop=detail,modelId=1159/https0dayinccom.jpg)](https://0day.myspreadshop.com/blackfingerprint-A5c3e49db1cbf3a0b9596b4d0?productType=111&sellable=ekXXmGonOyclynglNE87-111-22&appearance=5)
