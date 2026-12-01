# PWN Documentation

> **PWN** (/pōn/) - an open-source offensive-security automation framework and
> continuous-security-integration platform written in Ruby.
> 118 capability modules · 49 SAST modules · 85 AWS wrappers · 11 WWW drivers · 56 CLI
> executables · 6 LLM engines · a self-improving multi-agent AI · one REPL.

**Repo root:** `/opt/pwn` · **This wiki:** `/opt/pwn/documentation/` ·
**Rebuild diagrams:** `documentation/diagrams/build.sh`

---

## 🗺️ Start Here

| | |
|---|---|
| [What is PWN](What-is-PWN.md) | One-paragraph elevator pitch |
| [Why PWN](Why-PWN.md) | Design philosophy - why another framework |
| [How PWN Works](How-PWN-Works.md) | The five layers, with the architecture diagram |
| [Installation](Installation.md) | `gem install --verbose pwn` → `pwn setup` doctor/provisioner · capability profiles · `--migrate` state doctor |
| [General Usage](General-PWN-Usage.md) | Day-one cheat sheet |
| [Operability and Evidence](Operability.md) | Runtime writes, backups, cron, completion and deployment boundaries |
| [Configuration](Configuration.md) | `~/.pwn/pwn.yaml` (encrypted) - engines, keys, agent options · `pwn-vault` |
| **[All Data-Flow Diagrams](Diagrams.md)** | **29 SVGs** in one scrollable page |

## 🚪 Entry Points

| | |
|---|---|
| [The `pwn` REPL](pwn-REPL.md) | Pry shell with the whole `PWN::` namespace pre-loaded |
| [`pwn-ai` Autonomous Agent](pwn-ai-Agent.md) | Natural-language TUI + `pwn --ai PROMPT` one-shot · **TaskSummarizer** briefs · CORE_TOOLS until `may_finalize?` |
| [CLI Drivers `bin/pwn_*`](CLI-Drivers.md) | 56 executables (`pwn`, `pwn-ai`, `pwn-capd` + 53 `pwn_*`) for CI/CD |
| [Drivers (build your own)](Drivers.md) | Turn a REPL session into a shipped binary |

## 🤖 AI Subsystem  (`PWN::AI`)

| | |
|---|---|
| [AI / LLM Integration](AI-Integration.md) | OpenAI · Anthropic · Grok (OAuth) · Gemini · Ollama · Open WebUI |
| [Agent Tool Registry](Agent-Tool-Registry.md) | 16 toolsets · **152** LLM-callable tools |
| [Memory · Skills · Learning](Skills-Memory-Learning.md) | Introspection, reviewed skill updates and bundled SOP/module skills on first launch |
| [Mistakes](Mistakes.md) | **Negative feedback** - fingerprint failures · do-NOT-repeat · `[REPEATING]`/`[REGRESSED]` · inline self-correction |
| [Reinforcement Learning](Reinforcement-Learning.md) | **`Reward` + `Curriculum` + `Policy`** - outcome/process judges · preference ledger · self-play practice · live Q / REINFORCE (advisory) · export-ready LoRA gate |
| [MISSION CONTROL autonomy](Mission-Control-Autonomy.md) | One request end to end · the mission efficiency ledger (`~/.pwn/logs/mission_metrics.jsonl`) · `MISSION PRIORS` · `rsi_tick` efficiency regressions |
| [Extrospection](Extrospection.md) | World-awareness - snapshot · drift · intel · **watch** · **verify** · **rf_tune** · **osint** · serial · telecomm · packet · vision · voice · correlate |
| [Swarm (Multi-Agent)](Swarm.md) | Personas · ask · debate · broadcast · shared bus |
| [Sessions](Sessions.md) | Transcript persistence + reflection |
| [Session Workflow](Session-Workflow.md) | Keywords: `continue` / last session / write-then-read |
| [Cron](Cron.md) | Scheduled jobs. Fresh install seeds one `session_cleanup` coordinator; curriculum is not seeded |

## 🧩 Capability Namespaces  (`lib/pwn/*`)

| | |
|---|---|
| [Capabilities](Plugins.md) | 118 modules in 24 namespaces (RE, Scan, HTTP, Recon, Bounty, SCM, Auth, ...) and the old-name → new-name table |
| &nbsp;&nbsp;↳ [BurpSuite](BurpSuite.md) ⭐ | Preferred web proxy / scanner |
| &nbsp;&nbsp;↳ [TransparentBrowser](Transparent-Browser.md) | Headless / visible browser automation |
| &nbsp;&nbsp;↳ [NmapIt](NmapIt.md) | Network discovery |
| &nbsp;&nbsp;↳ [Metasploit](Metasploit.md) | RPC exploitation |
| &nbsp;&nbsp;↳ [Fuzzing](Fuzzing.md) | `Fuzz` · `Sock` · `Packet` |
| &nbsp;&nbsp;↳ [Hardware](Hardware.md) | Serial · BusPirate · MSR206 · Android · BareSIP |
| &nbsp;&nbsp;↳ [YubiKey](YubiKey.md) | Device management, hardware vaults and OATH MFA |
| [SAST (49 modules)](SAST.md) | Static analysis rules, Semgrep, and the test-case engine |
| [WWW (11 drivers)](WWW.md) | Site browser automations that are not bounty, recon, or source-control clients |
| [AWS (85 services)](AWS.md) | Cloud-security enumeration |
| [SDR](SDR.md) | GQRX · FlipperZero · RFIDler · SonMicro · **Decoder::* (21 protocols + Base/DSP)** · FFI-accelerated DSP |
| [Blockchain](Blockchain.md) | BTC · ETH helpers |
| [Bounty](Bounty.md) | Lifecycle / auth-replay tooling |
| [Reports](Reporting.md) | `Reports::Format` serializers, including SARIF, plus DefectDojo/Jira |
| [FFI](FFI.md) | Dispatcher only. Bindings live under Hardware::SDR, RE, and Runtime |
| [Banner](Banner.md) | 15 startup banners |

## 🛠️ Meta

| | |
|---|---|
| [`~/.pwn/` Filesystem Map](Persistence.md) | Every file PWN writes and why · `PWN::Config::Migrate` state doctor |
| [Troubleshooting](Troubleshooting.md) | Common errors and fixes |
| [Contributing](Contributing.md) | Conventions, RuboCop, spec rules |

---

<sub>Edit any `.md` directly. Edit diagrams in `documentation/diagrams/dot/*.dot`, then run `./build.sh`.</sub>
