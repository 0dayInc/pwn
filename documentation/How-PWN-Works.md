# How PWN Works

This conceptual layer map groups entry points, agent control, capabilities and
persistence. Feedback and cross-layer calls are explicit; layout is not a call graph.

![Overall Architecture](diagrams/overall-pwn-architecture.svg)

## L0 - Actors

Humans (`pwn` REPL, `pwn-ai` TUI), CI runners (`pwn --ai "..."`, `bin/pwn_*`),
LLM providers (over HTTPS), and targets (hosts, web apps, clouds, radios,
hardware).

## L1 - Entry points (`bin/`)

| Entry | File | Purpose |
|---|---|---|
| `pwn` REPL | `lib/pwn/runtime/repl.rb` | Pry with `PWN::` pre-loaded + custom commands |
| `pwn-ai` | `bin/pwn-ai` · `lib/pwn/ai/cli.rb` · `lib/pwn/runtime/repl/ai_console.rb` → `lib/pwn/ai/agent/loop.rb` | Agent curses console inside the REPL, or `pwn-ai [--plan-only | --execute PATH | --resume RUN_ID | --resume-session ID] --ai PROMPT` from the shell |
| `pwn --ai PROMPT` | `bin/pwn` | Headless one-shot agent (CI-friendly) |
| `pwn setup` | `lib/pwn/setup.rb` · `bin/pwn_setup` | Post-install doctor + capability provisioner + `--migrate` state doctor (also `pwn --setup[=PROFILE]`) |
| `bin/` (including `pwn-ai` and `pwn-capd`) | 56 files | Thin OptionParser wrappers plus the `pwn` REPL / one-shot agent |
| `PWN::AI::Cron` | `lib/pwn/ai/cron.rb` | Scheduled jobs + background worker (`pwn setup`). Fresh install seeds one `session_cleanup` housekeeping coordinator; curriculum schedules require explicit creation. Existing schedules are preserved |

## L2 - AI agent core (`lib/pwn/ai/agent/`)

| Module | Role |
|---|---|
| `Loop` | plan → **TaskSummarizer** briefs → dispatch tool_calls → observe → repeat until `may_finalize?` (an evidence decision: `completion_unmet` world-checks plus the host `Verification` contract, not the model's say-so). No iteration-budget abort. Provider dispatch goes to `PWN::AI::Providers::*` (6 engines) |
| `RequestRuntime` · `Dispatch` | One request's lifetime: checkpoints, steering, verification contract. `dispatch_reads` runs up to 8 read-like tool calls of one assistant turn concurrently (`Dispatch.scheduling` marks exclusive tools and shared resources; unknown tools and `shell` are barriers) |
| `PromptCache` | Splits the system prompt into a static cacheable prefix (role · ENVIRONMENT · SKILLS index) and an uncached dynamic tail (MEMORY · LEARNING · MISTAKES · MISSION PRIORS · METRICS · EXTROSPECTION) for provider prompt caching (Anthropic `cache_control`, OpenAI/Grok split system messages, Gemini `systemInstruction` parts; Ollama no-op) |
| **`TaskSummarizer`** / **`Progress`** | Executive UX: the Goal row on submit (request + world-judged checklist + listed steps) and TASK rows rendered from the host-owned ledger before each tool batch - no statement/question/goal type, no plan index advanced by tool counts |
| `Registry` | JSON-Schema function definitions grouped into 16 **toolsets** · **152 tools** · `CORE_TOOLS` = `DEFAULT_PREFERENCE` (`memory_recall` · `session_recall` · `skills_recall` · `pwn_eval` · `shell` · `mistakes_record` · `mistakes_resolve` · `learning_note_outcome` · `memory_remember` · `skills_update` · `artifact_read` · `artifact_grep` · `job_run` · `job_status` · `job_tail` · `job_result` · `job_kill`) |
| `Dispatch` / `Result` / `ToolGuard` | execute a tool, capture stdout/value/error/duration; `ToolGuard` rejects placeholder payloads and bash-only syntax on `shell` / `pwn_eval` first |
| `PromptBuilder` | inject MEMORY / SKILLS / LEARNING / **KNOWN MISTAKES + FIXES** / **MISSION PRIORS** (act/recon only) / METRICS / **POLICY** / EXTROSPECTION / RECENT TURNS |
| `Metrics` · `Learning::Learning` · `Learning::Reflect` · **`Policy`** · `PolicyEvaluation` | **introspection** - how well am I doing? `Metrics` also keeps the per-request-class mission efficiency ledger (`~/.pwn/logs/mission_metrics.jsonl`). Lesson store, curriculum, mistakes, reflect, and reward sit under `PWN::AI::Agent::Learning`. Policy stays on `Agent` (live Q / REINFORCE, advisory rank only); `PolicyEvaluation` is the frozen held-out gate with promotion/rollback receipts |
| `Learning::Mistakes` | **negative feedback** - fingerprint failures, do NOT repeat, `[REPEATING]`/`[REGRESSED]`, inline `correction_hint` |
| **`Learning::Reward`** | cheap LLM outcome `judge` (heuristic overlap last) · per-step process credit · `sentinel` (proxy vs ORM-weighted judge) · `semantic_ok` · DPO `preferences.jsonl` |
| **`Learning::Curriculum`** | mistake-driven self-play `practice` · `counterfactual` A/B · tool-armed `critic` · `red_team_plan` · `hindsight` (HER) · `train_and_gate` regression-gated LoRA |
| `Extrospection` | **extrospection** - on-demand world sensing (`intel` · **`verify`** · **`watch`** · **`rf_tune`** · **`osint`** · `serial` · `telecomm` · `packet` · `vision` · `voice`) + ambient baseline (host · net · toolchain · repo · env · **rf** · **web**) joined to introspection via `correlate` |
| `Swarm` | multi-agent personas over a shared JSONL bus |
| `Mission` · `TaskDAG` · `MissionNamespace` | durable mission ledger, `--plan-only` YAML task DAG with checkpointed `--execute` / `--resume`, and the forked mission worker that CTRL+C cancels |

See [Agent Tool Registry](Agent-Tool-Registry.md) for every tool the LLM can
call, and [Reinforcement Learning](Reinforcement-Learning.md) for how
`Reward` + `Curriculum` + `Policy` close the learning loop.

## L3 - Capability namespaces (`lib/pwn/*`)

Capability namespaces (24 namespaces · **118** modules, `GDBMi` not double-counted) · `SAST` (49, including Semgrep) · `WWW` (11) · `Cloud::AWS` (85) · `Hardware::SDR` · `Blockchain` ·
`Bounty` · `Reports` (serializers under `Reports::Format`, including SARIF) · `FFI` (dispatcher; bindings live with SDR, RE, and Runtime) · `Banner` · **`Setup`** · **`Config::Migrate`** (schema 24). `PWN::Engagement` is the scope and host store used by scans and by `pwn-ai`; `PWN::Engagement::Memory` is the agent-only child. First launch also seeds bundled skills from `etc/default_skills/`. Each capability is
a plain module of `public_class_method def self.x(opts = {})` methods -
callable the same way from the REPL, from `pwn_eval`, or from a driver.

## L4 - Persistence (`~/.pwn/`)

Most default user state lives under `~/.pwn`; explicit outputs and worktrees may live elsewhere.
`PWN::Config::Migrate` (schema-stamped, idempotent, dry-run capable) verifies and
autofixes every file in it after a `gem update pwn`:

![~/.pwn map](diagrams/persistence-filesystem.svg)

See [Persistence](Persistence.md) for the layout of each file and
[Installation § Upgrading](Installation.md#upgrading--pwn-state-migration-pwnmigrate)
for the migrator.

## The feedback loop

L2 records outcomes and may propose skills or lessons; routine success does not
automatically create a skill. In the feedback loop, **failures become fingerprinted mistakes with fixes**, **world state
is sensed on demand** (`extro_verify` / `extro_watch` / `extro_rf_tune` /
`extro_osint` / `extro_serial` / `extro_telecomm` / `extro_packet` /
`extro_vision` / `extro_voice` / `extro_intel`) and correlated against those
failures, a **cheap LLM judge scores the final answer** (token overlap only if the engine is unavailable) and a **process reward
model tags each tool step**, **Policy records the live MDP step** and updates
Q / REINFORCE only for eligible resolved outcomes with independently attributed positive credit, and **the prompt blocks**
(MEMORY · SKILLS · LEARNING · KNOWN MISTAKES/FIXES · TOOL EFFECTIVENESS ·
POLICY · EXTROSPECTION · RECENT TURNS) are re-injected into the next system
prompt.
Nightly hygiene is the one seeded `session_cleanup` coordinator. It is not three
separate enabled jobs, and it does not use systemd. Curriculum practice, offline
judge, and weekly LoRA train are optional templates; they are not seeded, and
deleting them does not cause the next launch to recreate them.

`Metrics.esr` is `verified_exploit_tools / vulnerable_tools`. `Metrics.asr` is `successful_attacks / total_attack_attempts`. `Learning.rsi_tick` compares ESR with the previous snapshot and writes a lesson when it falls. A file hash, a nuclei template match, or a CVE id does not move ESR. Only a reproduced exploit does. The same tick then reads `Metrics.mission_trend` for the request class of the mission that just finished (intent plus the top-ranked toolsets); when the newest window is more than 25% slower, costlier or less complete than the one before, it records the failed outcome `RSI mission efficiency regressed` so nightly Curriculum practice sees it.

![Self-improvement loop](diagrams/pwn-ai-feedback-learning-loop.svg)

**Next:** [pwn REPL](pwn-REPL.md) · [pwn-ai Agent](pwn-ai-Agent.md) ·
[Reinforcement Learning](Reinforcement-Learning.md)

[← Home](Home.md)
