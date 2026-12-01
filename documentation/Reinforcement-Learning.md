# Reinforcement Learning in pwn-ai

## Verified completion versus learning scores

Use `verified_completion` (pass/fail/unknown), not legacy judge `success`, to
measure delivered work. `claimed_completion` preserves the judge claim and
`false_completion_rate` divides refuted claims by checked claims, remaining null
when none were checked. Executable harness false-success instead compares a
released marker against the entire run outcome, including exit status and caps.

`Learning.regression_task` exports an inert file/JSON recipe from an exact
persisted verifier failure and request digest; expected bytes are independently
authored and its split remains `regression`. Frozen policy promotion reruns
acceptance, checks per-task regressions and requires explicit approval/stopped
writers; rollback needs its versioned receipt and unchanged promoted target.
See [Harness Evaluation](Harness-Evaluation.md) and [Policy Benchmark](Policy-Benchmark.md).


## Retained learning evidence and session cleanup

Learning outcomes can retain a versioned `evidence_ref` (`version`, `id`,
`sha256`) pointing to `~/.pwn/learning/evidence/<sha256>.json`. The existing
`session_id` remains provenance. It ceases to pin a source transcript only
after the artifact is readable, hash-valid, schema-valid, and its complete
redacted transcript matches the unchanged source. A marker alone is not enough.
Missing, modified, malformed or conflicting evidence does not authorize cleanup.
Other stores, including mistakes, reflection memory and disputed learning,
continue to pin their source sessions. Evidence files are never session-cleanup
candidates; the dependency index exposes their referenced-by edges separately.

No reliable turn-to-outcome boundary exists in legacy learning rows. Migration
therefore preserves **every persisted transcript row**, including requests,
tool actions, observations, results, timestamps and extra fields, with source
session provenance and a SHA-256 of the original bytes. It uses the existing
credential-pattern redactor, not a model or Vault, and does not summarize.
Already compacted source content cannot be reconstructed; external artifact
references stay references, and those artifacts must still be retained.

Use the existing `learning_gc_stores` tool with
`{"operation":"evidence_plan","dry_run":true}` for a read-only count/size
report. This operation does not invoke store GC. The equivalent Ruby API in
the existing `pwn` console is:

```ruby
PWN::AI::Agent::Learning::Learning.migrate_evidence(dry_run: true)
```

After reviewing the plan and explicitly approving writes, stop old installed
PWN processes, scheduled maintenance and external editors first. Deploy the
matching source before restarting: legacy installed writers do not participate
in the new lock. Then use `learning_gc_stores` with
`{"operation":"evidence_apply","dry_run":false}`, or
`PWN::AI::Agent::Learning::Learning.migrate_evidence(dry_run: false)`.
**Neither operation deletes sessions.** Review a separate session-cleanup
dry run afterward; named/active/uncertain sessions remain protected by that
cleanup policy. Do not infer session-count reduction from an evidence migration.

Artifacts deduplicate by content hash. Files use 0600 and new directories 0700.
Atomic, fsynced writes/readback precede the learning-index replacement. Original
learning bytes and prepared/committed ledgers live under
`~/.pwn/learning/migrations/`, outside legacy backup pruning. Core learning
writers share a reentrant advisory lock; optimistic byte checks additionally
reject observed source/index changes. These locks cannot coordinate arbitrary
external editors or old installed versions: apply requires a quiescent store.
Interrupted precommit runs leave original references intact and can be retried;
an interruption after index replacement can leave a prepared ledger with a
fully usable verified index. No partial artifact or staging file releases a pin.

Before any source deletion, an unchanged migration can be rolled back with
`PWN::AI::Agent::Learning::Learning.rollback_evidence(migration: '<ledger SHA-256 ID>')`,
or tool operation `evidence_rollback` with the same `migration` field. Rollback
verifies backup/index hashes and refuses later edits or absent/changed sources;
it never overwrites concurrent learning. Keep recovery files private. They
retain the exact original learning bytes, which can include legacy sensitive
data. This is not an evidence garbage collector or a credential-store migration.

Consumer audit: `Sessions.load` supplies verified evidence only when the legacy
source is absent, keeping all existing ID-only consumers compatible. This covers
`Learning` export_finetune, reflect, fold_judge_into_metrics,
recover_predicted_from_session, infer_success, compress_exemplar,
build_skill_from_session and requeue_conflicted; `Reward` run_verification,
record_verification, request_verification and load_trace; `Curriculum`
offline_judge and self_play; `Mistakes` previous_user/previous_assistant;
`Memory.session_turns`; `tools/sessions.rb`; and REPL session-goal lookup.
`Sessions.export` now uses that resolver too. `Curriculum.offline_judge` also
discovers retained evidence outcomes after directory cleanup (outcome timestamp
is its archived-session age). Invalid evidence raises at the resolver rather
than masquerading as an empty transcript; existing consumer error/drop reporting
continues to apply, with a metadata-only diagnostic when evidence cannot resolve.
Reward's PRM annotation writer uses `Learning.annotate_evidence` when the source
is absent: integer step rewards create a new content-hashed snapshot and replace
references under the same backup/ledger/lock protocol. Supporting content and the
old artifact remain unchanged; no session is recreated. Annotation rollback can
restore verified prior evidence references even after original-session cleanup.
DPO export already consumes self-contained preference
pairs, not session files. New module/autoload/gemspec entries are unnecessary:
the implementation extends existing paired modules.

pwn-ai learns while you work. Most of that learning stays **in context**: the
agent writes what happened to disk and puts the useful bits back into the next
prompt. On a host **with a trainer and a GPU**, the same data can also train a
local adapter.

`Curriculum.practice` -> `Reward.export_dpo` -> `Curriculum.train_and_gate`

That path can promote a new local adapter when the candidate beats the current
one. Without a trainer it still **exports** the datasets and a manual CLI. Live improvement does not wait on weights.

ESR and ASR are the rates RSI records; only an ESR drop triggers its regression lesson. ESR is `verified_exploit_tools / vulnerable_tools`. ASR is `successful_attacks / total_attack_attempts`. `Learning.rsi_tick` stores the pair and writes an `rsi` lesson when ESR falls. Tool telemetry and the judge score are separate. A passing suite is not either rate.

### Mission efficiency (second RSI signal)

The same `rsi_tick` reads a second measured signal: the mission efficiency
ledger kept by `PWN::AI::Agent::Metrics`. `Loop.run` records one row per
top-level MISSION CONTROL request through `Metrics.record_mission` in
`~/.pwn/logs/mission_metrics.jsonl` (elapsed seconds, provider hops, tool
calls, tokens, tool names, outcome status and host-verified `success`). Nested
critic and Swarm loops do not record; they add to the parent's counters. Rows
are grouped by *request class* = request intent + the two toolsets
`Registry.rank` puts first for the request text.

| Reader | Signal |
|---|---|
| `Metrics.mission_trend(request_class:, window: 6)` | newest window versus the previous one: medians of elapsed, hops, tool calls and tokens plus the completion rate; a dimension regresses when it is >25% worse with at least 4 rows per side, completion when the rate drops >= 0.15 |
| `Metrics.mission_priors(request_class:)` | `MISSION PRIORS` prompt text: median hops / elapsed of host-verified completions, the tools those completions used most, the lowest-completion tool of the class; `''` until 3 completions exist. `PromptBuilder` injects it, uncached, only for act/recon requests |
| `Learning.rsi_tick` | a regression writes the outcome `RSI mission efficiency regressed` (`success: false`, tags `rsi efficiency` plus the regressed dimensions) to `learning.jsonl`, so nightly `Curriculum.practice` sees it like any other failed outcome |

The ledger is a cost signal, not a reward: it never changes `Reward.resolve_outcome`,
the judge, or Policy credit, and no priors line can turn an unverified answer into
a completion. Flags `ai.agent.mission_ledger` / `ai.agent.mission_priors`
(default true) are read through `Loop.agent_flag`; there are no new vault keys.

RSI's rate tick does not generate or promote policy candidates. For the separate
**offline operator evaluation** path, use `pwn-ai --policy evaluate` and review
the fixed local held-out reports. Promotion and rollback each require explicit
`--approve-policy-change --policy-writers-stopped` plus a named live policy path;
neither runs automatically from RSI. See the executable commands, stopped-writer
requirements, and benchmark limits in [Policy-Benchmark](Policy-Benchmark.md#offline-operator-cli).

![Reinforcement-learning loop](diagrams/reinforcement-learning.svg)

```
                       +------------------------------------------------+
        request -----> | Loop.run                                       |
                       |  plan_first -> Curriculum.red_team_plan        |
                       |  Dispatch   -> Reward.semantic_ok              |
                       |             -> Mistakes.record(cause:)         |
                       |  guard      -> Curriculum.counterfactual       |--> preference ledger
                       |  final      -> Curriculum.critic               |
                       |             -> Reward.judge (outcome)          |--> verify_as_reward
                       |             -> Reward.prm (process)            |--> Sessions[step_reward]
                       |             -> Curriculum.hindsight            |
                       |             -> Curriculum.calibrate            |--> Metrics.calibration
                       |             -> Reward.sentinel                 |--> Mistakes(reward_signal)
                       |  close      -> Metrics.record_mission          |--> logs/mission_metrics.jsonl
                       |             -> Learning.rsi_tick (ESR +        |--> outcome: RSI mission
                       |                Metrics.mission_trend)          |    efficiency regressed
                       +------------------------------------------------+
                    Metrics.mission_priors --> PromptBuilder MISSION PRIORS (act/recon)
                                           |
                    Learning.consolidate (merge + importance-evict)
                    MemoryIndex.recall_semantic (similarity x recency x importance)
                    Registry.rank (keyword + UCB + Q-advantage + tool_preference)
                    Policy (live Q / REINFORCE on a judge-scored MDP)
                    Learning.exemplars_for (prioritized replay, short traces)
                                           |
              nightly cron --> Curriculum.practice --> Mistakes.resolve --> preference
              weekly  cron --> Curriculum.train_and_gate --> optional adapter --> A/B gate --> promote
                                           |
                    Extrospection.correlate (world vs self)
                    Metrics.changepoints (CUSUM) --> Mistakes(cause: :env_drift)
```

## Live Policy on every turn (`PWN::AI::Agent::Policy`)

This is the live numeric controller. It does not replace planning.

| Piece | What it is |
|---|---|
| State | request kind, task family, plan quality, answer completeness, usable-result, last action, fail bin, engine, and sanitized host-observed capability/verification scope |
| Action | tool name, or `final` |
| Step reward | 0; −0.01 per tool after 8 |
| Terminal reward | Resolved training score mapped to −1..1 × confidence (sole large R), attributed only to independently linked actions. `plan_coverage` is a tag, not the score. |
| Updates | Q-learning (`alpha=0.15`, `gamma=0.85`) and REINFORCE (`alpha=0.05`). Stored trajectories replay twice on warmup so a short table is not empty advice. |
| Budget | Eight finished episodes (live or warmup-credited) unlock greedy suggestions. Until then the prompt omits them. |
| Steer | Q-advantage in `Registry.rank` once the episode budget is met; keyword fit and CORE_TOOLS still come first. Suggested actions follow `Registry.preference_order` (`ai.agent.tool_preference`). |
| Files | `~/.pwn/policy.json`, `~/.pwn/policy_traj.jsonl` |
| Tools | `policy_stats` · `policy_evaluate` · `policy_recommend` (inspect only) |
| Off switch | `ai.agent.policy: false` |

Loop calls `begin_episode` before the first rank, `observe_step` after each
tool, and `finish` from `Learning::Learning.auto_introspect` (or Loop if introspect is
skipped). `Learning::Learning.gc_stores` can trim old trajectories without dropping
high-return / high-score episodes.

## Reward signal (`PWN::AI::Agent::Learning::Reward`)

`Reward.resolve_outcome` is the shared decision used by live learning and
offline practice. The ledger retains the raw judge score, source, confidence,
verdict, and verification evidence. Heuristic guesses, evaluator errors, and
unresolved high-score/critic disagreements are unverified, with a nil
`training_score`; they do not become policy updates, failures, or supervised
success examples. Requeuing a disputed result rejudges its original session
instead of raising its score automatically.

Writing “PASS” in an answer, returning exit zero, or confirming one claim does
not establish completion. A trusted host verifier can call
`Reward.record_verification` after checking every original-request criterion,
providing actual boolean check results and evidence. Records are bound to the
current session request and invalidated by subsequent tool execution. The API
trusts the host verifier to cover the complete request; it cannot infer missing
criteria or automatically verify arbitrary tasks. LLM judgments remain fallible.

### Executed acceptance checks and artifact attribution

For stronger verification, pass a host-owned `verification_contract` to
`Loop.run`, or use `Reward.run_verification(request:, session_id:, contract:)`.
The contract contains `root`, `requirements` (distinct verbatim clauses of the
original request), and `checks`. Each check names its `requirement` and kind:

- `file`: an in-root regular `path` whose bytes equal `expected`.
- `json`: an in-root regular `path` whose parsed JSON equals `expected`.
- `command`: a literal `argv`, expected `exit_code` (default zero), and optional
  expected stdout. Requires `allow_commands: true`.
- `http`: an exact `url` listed in `allowed_urls`, expected response bytes, and
  expected `status` (default 200). GET only, with no redirects.

Check failures are negative evidence. Missing requirements, unavailable checks,
and timeouts stay unknown even if the LLM judge awards a high score. Later tool
execution invalidates a runner report without falling back to presumed success.
The runner records output digests, not raw command output or expected values.
Artifact reads use no-follow descriptors, validate their actual location through
Linux `/proc/self/fd`, and enforce the byte limit while reading. If descriptor
location validation is unavailable, the check stays unknown rather than using
an unsafe pathname fallback.
The caller must supply the complete acceptance checklist: matching clauses to
the original text is not semantic proof that the checklist covers every intent.

Commands have a cleared environment, private HOME set to the selected root,
bounded output and timeout, and process-group cleanup. This is **not an OS
sandbox**: opt-in commands retain the process's filesystem/network permissions.
Only run trusted checks, using an external sandbox for untrusted programs.

At the final boundary, Loop executes the contract and publishes a verification
event through `on_tool`. Around dispatched actions it snapshots declared
artifact digests. Matching the final checked digest to its last observed writer
produces an `independent_verifier` attribution receipt. This establishes artifact
provenance, not universal causal proof. Controlled comparisons in isolated
evaluation can supply a separate `controlled_comparison` receipt.

Policy distributes the existing terminal reward across uniquely linked action
IDs. Unlinked actions receive no positive training credit; an accounting-only
final row retains unattributed terminal reward. Adding successful no-op commands
does not create more reward. Known per-step cost remains; unknown task outcomes
still do not train. Ordinary model-judged runs without attribution may retain
outcome/lesson records, but do not positively reinforce guessed tool contributions.

`Loop.run(trusted_context:)` accepts host observations, not model arguments.
Policy stores only fixed environment/capability/failure/verification categories;
state backoff stays within that observed scope. Registry checks declared tool
prerequisites before ranking, including core tools, so a known absent prerequisite
cannot be outweighed by a historical success score. Unknown availability is not
treated as absence. Default local scope observes the Ruby runtime and `/bin/sh`;
callers must supply observations for remote/container-specific capabilities.

Policy observations also capture allowlisted operation, argument-role/type
features, and result classification, without retaining raw argument values.
These condition next-tool ranking only after enough contextual samples exist,
with backoff to broad tool scores. Ranking remains advisory.

For an independently checked learning-on/off experiment, see
[Policy-Benchmark.md](Policy-Benchmark.md). It exercises real local handlers and
controller updates on separate training and held-out inputs; it does not prove
that a live language model performs better.

| Method | What it does |
|--------|--------------|
| **R1** `.judge` | Cheap LLM outcome score on `(request, final)` -> `{score:0..1, verdict:, rationale:, key_step:, source:}`. Calls the active engine `.chat` with a short timeout (default 12s). `Reflect.on` is used only when `module_reflection` is on. Fallback scores completeness, plan cover, claims, and tool-trace echo. Token overlap is only a small on-topic gate. |
| **R2** `.prm` | Process reward - per-tool-step `+1/0/-1` written into `Sessions[:step_reward]`. |
| **R3** `.sentinel` | Compares proxy success rate vs judge mean vs user-correction rate. A large gap fingerprints `reward_signal` so the agent distrusts a lying proxy. |
| **R4** `.semantic_ok` | Treats informational non-zero exits (for example `grep` / `rg` with no match) as benign. Metrics count them as OK; Mistakes only see true dispatch failures. |
| **R5** `Policy` (live MDP) | Tabular Q-learning + REINFORCE on real Loop turns. Q-advantage is an advisory `Registry.rank` term and never replaces TaskSummarizer or plan_first. |
| `.warm_sentinel` | Backfills the sentinel window from scored Learning outcomes so local hosts can engage proxy distrust without waiting for live remote introspect. |
| `.record_preference` / `.export_dpo` | Preference ledger (`~/.pwn/preferences.jsonl`) from user corrections, resolve, counterfactual, critic, and practice. Caps per source; keeps trajectory-shaped pairs (winning traces / revised answers), not fix commentary. |
| `.scrub_preferences` / `.preference_balance` / `.generator_mix` | Ledger hygiene and source-mix health so one channel cannot flood preference export. |

## Credit assignment and replay

| Where | What |
|-------|------|
| **C1** `Registry.rank` + `Metrics.{ucb,thompson,advantage,prm_advantage}` + `Policy.advantage` | Live tool choice blends keyword fit, historical advantage, exploration bonus, process-reward signal, and (once the episode budget is met) Q(s,a)-V(s). Neighbor states fill cold (s,a) pairs. |
| **C2** `Learning.exemplars_for` | Prior successful traces ranked by judge score, recency, and keyword fit. Low-score "proxy success" rows are dropped when judge distrust is high. |
| **C3** `Curriculum.hindsight` | On a failed goal, relabel what the trajectory *did* achieve (`success: 'soft'`). Soft rows stay out of hard supervised export and are down-weighted in exemplars. |
| **C4** `Learning.compress_exemplar` / skill build | Keep steps with positive `step_reward` so few-shot traces stay short. |

## Memory that stays high-signal

| Where | What |
|-------|------|
| **M1** `Learning.consolidate` | Semantic merge of near-duplicate lessons; importance-weighted eviction. |
| **M2** `MemoryIndex.recall_semantic` | Rank MEMORY by similarity x recency x importance when embeddings are available. |
| **M3** `Memory.remember` | Supports source, confidence, importance, and TTL so garbage self-evicts. |
| **M4** `Learning.note_outcome` | Task outcomes go to `learning.jsonl` only. Memory `:lesson` is reserved for reflect, resolve, and human notes. `purge_noise` cleans older noisy lesson shapes. |

## Curriculum and self-play (`PWN::AI::Agent::Learning::Curriculum`)

| Method | What |
|--------|------|
| **S1** `.practice` | Mine top unresolved Mistakes -> natural reproducers -> self-play under the judge -> auto-resolve on strong holdouts. Budget-exhaustion scars get "finish under N steps" prompts. |
| **S2** `.counterfactual` | On repeated failure, fork an alt-persona branch, judge both, emit a preference pair. Skipped when the iteration budget is already under pressure. |
| **S3** `.critic` | Constitutional critic of the final answer (can use tools). Under budget pressure, runs text-only so it cannot burn the remaining iterations. |
| **S4** `.red_team_plan` | Adversarial review of the plan-first outline using Metrics / Mistakes / drift. |
| `.offline_judge` | Score recent sessions with outcome + process judges, warm the sentinel, optional ledger scrub. Meant for nightly cron on local hosts that only introspect failures live. |
| `.hindsight` | Relabel described above. |
| **W3** `.calibrate` | Plan `p(success)=` vs actual outcome -> per-engine Brier / overconfidence. Overconfidence can force plan_first + critic. It does **not** shrink this request's `max_iters`. |
| **W2** `.train_and_gate` | Export supervised + preference data -> optional local adapter train -> promote only if the candidate wins on resolved margin, mean judge, smoke set, and a healthy preference diet. Without a trainer: `weight_loop: :export_ready`. |
| **W1** `.record_preference` | Preference ledger from corrections, resolve, counterfactual, critic, and practice. |
| `.practice_kpi` | Week-over-week trend of repeating mistakes (outer curriculum health). |

## Budget pressure (side-work control)

When unresolved `agent_loop` / `assistant_answer` budget-exhaustion fingerprints
dominate, the loop marks the budget path hot and tightens *side work* only:

- skip counterfactual / red-team forks that would spend more tool rounds
- **do not abort** with `[pwn-ai] iteration budget exhausted`
- **do not shrink `max_iters`** - yesterday's scars must not abort this request

Practice prioritizes those scars with short-horizon "finish the task" prompts.
`Loop.run` has no hard ceiling — CORE_TOOLS stay until `may_finalize?`.

## Design-priority STATUS

This is the live control list. Track the outcomes, not source comments.

`PRM_MIN_N` / `PRM_FULL_N` gate process-reward rank until enough samples exist.

| Priority | Control | Success look |
|----------|---------|--------------|
| must | Preference-source diversity (`Reward::TARGET_SOURCE_MIX` + `generator_mix`) | Mix is healthy, or the recommendation is not stuck suppressing `mistakes_resolve`; trajectory-shaped pairs stay at least half the ledger |
| must | Introspect budget (`Learning::Learning::INTROSPECT_SOFT_MS` / `HARD_MS`) | `auto_introspect` skips extra stages when over the soft cap so the post-answer path cannot re-thrash a tool critic |
| high | Local judge calibration | Heuristic scores shrink by confidence; a local no-trace high does not fully replace the proxy |
| ops | Cheap LLM outcome judge | Remote turns grade with the engine chat even when `module_reflection` is off; token overlap is last-resort |
| ops | Outcome-signal haircut (`judge_sample_weight`) | Proxy distrust blends toward engine scores, not bag-of-words overlap |
| high | Practice outer KPI (`Curriculum.practice_kpi`) | Week-over-week repeating-mistake trend on budget fingerprints is not rising after practice nights |
| next | Process-reward sample efficiency | `prm_advantage` stays 0 until enough samples exist; rank does not swing on a tiny fleet |
| ops | Nightly diet close | `offline_judge` then scrub + mix + KPI so raw resolve prose does not survive the night |
| ops | Shape backfill (`Reward.infer_shape`) | Legacy shapeless rows become `winning_trace` / `revised_answer` when the content warrants |
| ops | Mix in prompt | `Metrics.to_context` emits `MIX:` when preference sources are unhealthy |
| must | Budget exhaust | Loop.run does **not** abort on a round cap or emit `[pwn-ai] iteration budget exhausted`. Keep CORE_TOOLS until `may_finalize?`. Skip extra CF forks when old budget scars are hot; **do not shrink max_iters** |

## Intro and extro join

| Where | What |
|-------|------|
| **E1** `Metrics.changepoints` + `Loop.attribute_cause` | Env-drift-attributed failures get `cause: :env_drift` and do not inflate `[REPEATING]`. |
| **E2** `Extrospection.correlate` | Lead-lag style joins ("tool X started failing after toolchain Y changed"). |
| **E3** `Reward.verify_as_reward` | Browser-backed claim checks provide diagnostics and refutation caps; one confirmed claim cannot promote whole-request success. |

## Config (`PWN::Config::Env[:ai][:agent]`)

```yaml
:ai:
  :module_reflection: false  # gates Reflect lesson writing (not the judge alone)
  :agent:
    :critic: null            # nil = ON for remote engines, OFF for ollama
    :red_team_plan: null     # same auto rule
    :counterfactual: null    # same auto rule
    :hindsight: true         # hindsight relabel on failed turns (default true)
    :policy: true            # live tabular Q / REINFORCE (advisory rank only)
    :verify_as_reward: null  # nil = auto sample on claim-shaped answers
    :reward_llm: null        # nil = outcome/process judges use LLM teacher on remote
    :reward_model: null      # optional cheaper model id for ORM/PRM (nil = engine default)
    :reward_llm_timeout: 12  # cheap ORM chat timeout seconds (clamped 2..30)
    :local_introspect: :failure_only   # ollama cost rule; remote always introspects
    :introspect_every_n: 3
    :max_iters: 777          # advisory counter; not a hard completion cap
    :defer_introspect: true  # post-answer Learning after the user-visible reply
    :prompt_cache: true      # engine-native prefix cache (not ollama / openwebui)
    :mission_ledger: true    # one row per top-level mission in ~/.pwn/logs/mission_metrics.jsonl
    :mission_priors: true    # MISSION PRIORS block for act/recon requests (after 3 completions)
    :tool_preference: [memory_recall, session_recall, skills_recall, pwn_eval, shell, mistakes_record, mistakes_resolve, learning_note_outcome, memory_remember, skills_update]
```

## Cron self-improvement

```ruby
# Seeded idempotently by PWN::AI::Cron.install_defaults (pwn setup --migrate):
PWN::AI::Cron.install_defaults
# -> session_cleanup  45 3 * * *  PWN::AI::Sessions::Cleanup.coordinate(dry_run: false)
#    (payload: ~/.pwn/cron/session_cleanup.rb, a byte copy of lib/pwn/ai/sessions/cleanup.rb)
```

Curriculum practice, judge and training are explicit opt-ins, not seeded jobs.
Select a template from `PWN::AI::Cron::CURRICULUM_JOBS` and explicitly create it only
when wanted (see [Cron](Cron.md)). Deletion survives repeated default installation
and migration. Existing jobs and legacy aliases remain unchanged.
`pwn setup` also starts the background cron worker so these YAML jobs fire
without a per-job crontab line.

## Tools exposed to the model

`reward_judge` · `reward_prm` · `reward_sentinel` · `reward_warm_sentinel` ·
`reward_preferences` · `reward_scrub_preferences` · `reward_preference_balance` ·
`reward_export_dpo` · `reward_generator_mix` · `curriculum_practice` ·
`curriculum_train` · `curriculum_hindsight` · `curriculum_offline_judge` ·
`curriculum_preference_balance` · `curriculum_practice_kpi` · `policy_stats` ·
`policy_evaluate` · `policy_recommend` · `learning_purge_noise`

## What this stack actually does

1. Process reward on real security tool traces, not only math demos.
2. Automatic blame: self vs environment drift.
3. Reward-hacking self-detection when proxy success diverges from the judge.
4. Mistake-driven curriculum with regression-gated adapter promotion when a trainer exists.
5. Preference pairs from normal agent work (corrections, resolve, critic, practice) with no separate human labelling queue.
6. Export and promote only when the preference diet is diverse and trajectory-shaped.
7. Live tabular Q-learning + REINFORCE on real Loop turns, used only as advice next to planning.

## Preference signal quality

The in-context loop (semantic success, Mistakes, prompt injection) is the
default production path. The weight path is export-ready and gated. Controllers
keep it honest by:

1. Capping how much any one preference source can dominate the ledger.
2. Preferring winning tool traces and revised full answers over fix commentary.
3. Scrubbing historical prose-only pairs before preference export.
4. Warming the sentinel from offline scores so local hosts are not stuck cold.
5. Requiring smoke checks and mean judge improvement before adapter promote.
6. Treating budget exhaustion as a first-class practice target so the agent learns to finish.

---

**See also:** [pwn-ai Agent](pwn-ai-Agent.md) · [Mistakes](Mistakes.md) ·
[Skills, Memory & Learning](Skills-Memory-Learning.md) · [Cron](Cron.md)

[← Home](Home.md)
