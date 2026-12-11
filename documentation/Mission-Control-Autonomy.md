# MISSION CONTROL autonomy: assessment and the mission efficiency loop

This page records how pwn-ai carries a MISSION CONTROL request to completion
without an operator in the loop, what was measured when that path was
assessed, and the closed loop that now measures speed, cost and accuracy per
request class so the agent can tell whether it is getting better.

Everything below names the code that does the work. When a statement and the
tree disagree, the tree wins; this page is a map, not a contract.

## 1. The path of one request

1. Composer -> mission worker. `PWN::Runtime::REPL::AIConsole` hands the
   draft to `PWN::AI::Agent::MissionNamespace`, which forks the mission into
   its own process group under the capability sandbox
   (`PWN::AI::Sandbox`, Landlock on Linux). CTRL+C terminates that group,
   providers, tools and detached descendants; MISSION CONTROL returns to
   ready only after cleanup.
2. Admission. `PWN::AI::Agent::Loop.run` opens a `Submission::Scope`, takes
   the exclusive execution lease, builds the `RequestRuntime` (cwd, engine
   route, verification contract, cancellation) and begins a `Policy`
   episode. The original operator request is the only goal the model sees.
3. Prompt. `PWN::AI::Agent::PromptBuilder.build` assembles the system prompt:
   a static head (role, ENVIRONMENT, SKILLS index) that `PromptCache` marks
   cacheable for Anthropic, OpenAI, xAI and Gemini, then the dynamic blocks:
   RECENT TURNS, MEMORY, TASK SKILLS (see "Retrieved skills" below), LEARNING
   (recent outcomes and failures with a cause crumb, those sharing the
   request's vocabulary first), KNOWN FIXES (`Mistakes.to_context`), MISSION
   PRIORS (see section 3), TOOL EFFECTIVENESS, POLICY and EXTROSPECTION when
   the run is stuck or the harness is expanded, then TOOL USE. The TOOL USE
   section names only the DOMAIN TOOLS actually offered for this request and
   which offensive CLIs are present on the host (`HOST TOOLCHAIN`), so no hop
   is spent on `which nmap`.
4. Tool schema. `PWN::AI::Agent::Registry.definitions` ranks tools for the
   request text (`Registry.rank`: keyword fit, tool advantage, UCB
   exploration, PRM advantage, policy Q and operator preference) and filters
   by prerequisites and trusted context, so the model sees a slim, relevant
   schema rather than the whole catalog. Offensive wording (vulnerabilities,
   black box, CVE, firmware, fuzz, exploit, report) selects work classes
   (`Registry.domain_classes`), and the evidence chain of each class
   (`DOMAIN_PINS`: engagement_open, recon_run, nmap_scan, nuclei_scan,
   http_replay, finding_record, verify, chain_score, finding_report, ...)
   rides beside `CORE_TOOLS` with or without the keyword router; local
   engines get the lean spine (`DOMAIN_PINS_LEAN`, about 9 KB of schema)
   instead of the full set. The schema is refreshed after every observation
   so routing changes reach the next hop.
5. Provider hop. `Loop.call_engine` -> `RequestRuntime#call` (timeout
   mutation, transient retry, provider hop debug line) -> the engine module's
   `chat_with_tools`. Usage is published to the TUI and to the mission
   counters.
6. Tool execution. `RequestRuntime#scheduled_calls` batches the assistant's
   tool calls (at most 8 per batch, `Dispatch.scheduling` decides exclusivity
   and shared resources) and runs the read-like calls of a batch concurrently
   (`dispatch_reads`), then the loop processes results in order:
   `Dispatch.call` (ToolGuard, Confirmation tiers, sandbox), repeated-payload
   extinguishing (`note_same_payload!`, `checkpoint_result`),
   `Result.condition`, artifact and verification snapshots,
   `Metrics.record`, `Policy.observe_step`, `Mistakes.record` with a
   correction hint, counterfactual A/B at the repeat threshold
   (`Curriculum.counterfactual`) and frontier escalation when a local engine
   is stuck (`escalate`).
7. Completion. A reply without tool calls is a candidate final answer, never
   a decision. `may_finalize?` / `completion_unmet` check the world: declared
   deliverables exist and were written, named hosts/skills/techniques were
   touched, a named duration elapsed, the verification contract passed
   (`Learning::Reward.run_verification`), issue work has PoC evidence.
   Unmet clauses bounce the model with a `completion_nudge`; a hard gap
   (`completion_gap.stop_reason`) returns a blocked notice instead of a
   claim.
8. Learning. `Learning::Learning.auto_introspect` (deferred off the reply
   path by `TurnFinalizer` when a user is waiting) runs the judge
   (`Reward.judge`, LLM ORM first, heuristic capped at 0.70), critic,
   reflection into memory lessons, `rsi_tick`, `SkillReview`, then
   `Policy.finish` pays terminal reward only for attributed, verified
   outcomes. `Curriculum` jobs (practice 03:00, offline judge 03:30, weekly
   train 04:00 Sunday) replay and re-judge; `PolicyEvaluation` keeps policy
   promotion frozen, held out and reversible.
9. Ledger. `Loop.run`'s ensure block closes the mission row (section 3)
   whatever the exit path: complete, blocked, incomplete, verification error
   or cancelled.

## 2. Assessment by dimension

Speed. Latency is dominated by provider hops and the number of iterations.
Already in place before this pass: prompt caching of the static prefix,
concurrent read-like tool dispatch, relevance-slimmed tool schemas, history
compaction (`compact_history!`, tool-body spill), same-payload extinguishing
so a stuck model cannot burn iterations on an identical call, and the
timeout mutation ladder for slow engines. Gap found: nothing measured wall
time per request, so a slower week was invisible unless the operator
noticed.

Efficiency. Token spend is bounded by `PromptBuilder.budget`, compaction and
the per-tool session budget; `Metrics.record_tokens` keeps engine totals.
Gap found: cost was never attributed to a request, so "this kind of mission
now costs twice the hops it used to" could not be stated or acted on.

Accuracy. Completion is evidence-gated (world-check, verification contracts,
artifact observations, PoC requirements for issue work), the judge cannot
promote a heuristic guess into success, the false-completion rate uses
checked claims only, and `Submission` keeps blocked/incomplete/cancelled
distinct from complete. Gap found: the agent had no record of which tool
paths actually completed requests like the current one, so every mission
rediscovered the path from the catalog.

Learning. Lessons (memory), mistakes with fixes, exemplars, distilled skills,
policy routing values, calibration and the exploit success rate (ESR) are all
persisted and fed back. Gap found: `rsi_tick` compared only ESR, an attack
metric; a mission that stayed correct but became slow, expensive or stopped
completing did not count as a regression anywhere.

Breadth. New work is absorbed through module skills (one per PWN module),
operator skills, retrieved `TASK SKILLS` and `skills_recall`, `pwn_eval` over
the whole `PWN` namespace, host preflight (`PreflightChecker`, living off the
land, `HOST TOOLCHAIN`), and escalation to a frontier engine when a local one
is stuck. The ledger's class label tells which request classes have never
completed and which skills ride on their failures, which is the input for the
next round.

### Retrieved skills (RAG) and their feedback (RSI)

Before the first hop, `PWN::AI::Agent::SkillLoader` ranks every SKILL.md
under `~/.pwn/skills` (operator and bundled domain skills plus the `pwn/`
module cards) against the original request: lexical BM25 over name,
description, trigger lines, headings and body head; negated clauses ("ensure
no source code is reviewed") are dropped from the query so code-review skills
do not win a black-box pentest; offensive vocabulary is expanded at half
weight so "analyze ... for vulnerabilities" reaches the pentest procedures;
thresholds scale with the catalog so chit-chat loads nothing. The best few
(`ai.agent.skill_rag`, engine defaults 3 procedure skills + 2 module cards in
20 000 bytes, 2 + 1 in 6 000 bytes for local engines) are inlined as the
`TASK SKILLS` block, Procedure/Pitfalls/Verification sections first, with a
`skills_recall / skill_view <name>` pointer when a skill was trimmed.
`skills_recall` uses the same ranker, so the model's manual search and the
harness's automatic load agree.

The loaded names are written to the mission row (`skills_loaded`). From
there: `Metrics.mission_priors` lists the proven skills of the cheapest
host-verified completions; `SkillLoader.priors` reweights the next ranking
(a skill that rode on completions ranks up, one that rode on failures ranks
down); `SkillReview.note_reuse` counts every ride as a retrieval and every
completion as reuse; and `Learning.rsi_tick` writes one failed outcome
(`RSI skill review <name>`) per window for a skill that keeps riding on
failed missions of a class the harness completes without it, pointing
`skills_update` / `skill_view` at the procedure to fix. The next mission
loads the revised text.

### Time to first action

One planning hop: when `plan_first` runs it asks for `TASKS:` (plain-English
tasks the TUI shows) and `CALLS:` (the tool outline) in the same reply, so
the task compass no longer costs a separate provider call. A reply that
carries an action the adapter could only display (no native `tool_calls`)
is bounced once with a nudge to re-issue it as native calls instead of
ending the mission with "an action was not processed"; chat turns and
tool-less turns never bounce. Local engines keep at least `num_ctx / 16`
bytes of a tool result inline (`Result.context_floor`), so a 4 KB curl
response is read in two pages, not 142.

### Mission memory and the evidence stores

`history_keep_tool_pairs` keeps the provider payload small, but a local
model then forgets what it did an hour ago. `PWN::AI::Agent::Progress` is
the host's memory: every dispatch updates a ledger (tool counts and failures,
the endpoints and hosts the call actually reached — shell variables and
`for` loops resolved, one row per path with a repeat count, nothing from a
refused call, a recall, an artifact page or an evidence-store call — files
left on disk that are non-empty and newer than the request, findings
recorded, reports rendered and which engagement each drew on, engagement
state, the gaps the last evidence check left open), and after each
compaction the ledger is re-injected once as the `[pwn-ai] PROGRESS` message
directly after the request, with a derived next step (record confirmed
issues with `finding_record`, verify the findings a rendered report lists,
then `finding_report` to the deliverable path). The block has a byte budget
(`Progress::MAX_BYTES`), and that budget is spent in order: the lines that
decide the next step (findings, report verdict, unmet, checklist, `next:`)
are kept whole, and the history lines (endpoints, hosts, files) shrink to
"most repeated first … +N more". A 956-hop run on the old tail cut lost the
checklist and `next:` from hop 115 onward; the same log replayed through the
budgeted block keeps both in all 968 blocks. A text-only reply that failed
the evidence check is trimmed to a 1 200-character head and ages out of
history with the tool pairs around it instead of being pinned for the rest
of the run.

A rendered report is treated as the model's claim that its findings are
results, and the host judges that claim from the findings store it owns.
`Progress.issue_work` reads the rows of every engagement a `finding_report`
in this request rendered from: `reported`, `reproduced` (`verification_status`
`reproduced` or `still_open`, set only by `finding_record op=verify` running
the PoC), `pending` (never executed). When a request-named target or a
reported asset was probed in this request and no reported finding was
reproduced, the checklist carries `reported findings reproduced: 0 of N`
as an open clause, `next:` names `finding_record(op: 'verify', …)` with the
pending ids, `Loop.completion_unmet` adds
`issue_work_unverified:0 of N findings in <report> reproduced (N never executed)`
so a final is bounced with that steer, and a second final over the same
rows ends the request as `[pwn-ai] blocked … Reported findings were not
reproduced` instead of accepting it. A request that only renders a report
from earlier work and probes nothing is never asked to reproduce it, and a
report whose every finding was executed (reproduced or failed) is not held.
`finding_report` returns `engagement`, `reproduced` and `unverified` beside
the byte count, and a `REPORT_EMPTY` answer says whether the findings held
under another engagement were recorded by this request or an earlier one.

The same ledger is what the operator watches. Each TASK row in the SESSION
pane is `Progress.task_line`: the completion contract's clauses judged
against the world (`PDF /tmp/report.pdf absent` — or `empty`, or `older than
this request` for a file an earlier run left behind — `findings recorded: 0`,
`reported findings reproduced: 0 of 8`, `127.0.0.1 not yet probed`) followed
by `now:` — what the batch about to run
does, in English (`HTTP requests to 127.0.0.1`, `read session_dump.txt page
3/5`, `python3 script`), or the model's first THINKING sentence. A row
appears only when a clause flips, the kind of activity changes, a harness
decision redirects the model (`redirected: SCOPE_DENY: out_of_scope: ...`,
`PAGING_LOOP`), or the mission ends (`finished after 327 tool calls
(artifact_read×231, shell×89, ...)`). The Goal row on submit shows the same
checklist as `open:` clauses plus the steps the operator numbered or the
planning hop's `TASKS:`. No plan index is advanced by tool counts or by words
in a tool result, so the TASK row and the TOOL/RESULT rows beneath it can no
longer disagree: a web-application run that paged one dump for 90 hops showed
"write the report" for 300 tool calls under the old summariser; the same log
replayed through the ledger renders 98 distinct rows for 327 tools, each
naming the file, host or redirect the TOOL rows carry. TASK and THINKING rows
are mirrored whole into the `/debug` request log.

The evidence stores themselves are controller persistence: the sandbox keeps
`~/.pwn/engagements` and `~/.pwn/findings.jsonl` out of every tool grant, so
`Dispatch::CONTROLLER_STORE_TOOLS` (`engagement_open`, `engagement_close`,
`engagement_status`, `finding_record`, `chain_score`, and the run's own
bookkeeping `mistakes_record`, `mistakes_resolve`, `learning_note_outcome`,
`progress_note`, whose stores `mistakes.json`, `learning.jsonl` and the
PROGRESS ledger are controller state too) run their handlers on
the controller like `memory_remember`'s receipt path; `finding_report` stays
sandboxed because it writes the operator's deliverable path. A sandbox
denial is classed `sandbox_denied` in the Mistakes ledger, never as a host
permission problem. A store handler's own failure envelope is a definitive
outcome (`failed`, replayable), not an uncertain side effect; only a timeout
or an interrupted mutation stays `uncertain`, and that one withholds the
model's final text on purpose — a success claim the host could not verify
never reaches the operator as the answer (the text stays in the request log).
Finally, every exit path of `Loop.run` writes its final
text to the request log, so a mission that ends on a notice or a provider
error is explained in `/debug` output.

The scope guard that protects those engagements reads real network targets
only: URLs, typed `host` / `url` / `target` fields, bare IPv4 / IPv6 and
dotted names that are not path segments, method calls, files or one-letter
receivers; an IPv4 CIDR is checked as a range; in-command shell variables
are expanded and the literal part of a URL authority is what gets judged
(`http://127.0.0.1$p` is `127.0.0.1`), tokens inside a query or `%XX`
escape (`user%40example.com`) and code identifiers (`urllib.parse`,
`self.link`, `ASP.NET`) are not hosts. `engagement_*` arguments define the
scope and are not checked against the previous one — but the request is the
authorization: `PWN::Engagement.unauthorized_scope` refuses any
`engagement_open` entry the request did not name (or a loopback alias, a
CIDR holding a request IP, a subdomain of one) as `SCOPE_DENY` without
touching the engagement, so a mission cannot widen its own scope to silence
denials. A `SCOPE_DENY` / `ROE_DENY` result is a policy decision
(`Learning::Mistakes.harness_decision?`), never a failure signature — otherwise
one mission's local-file commands become the next mission's "extinguished"
list. Identical-payload checkpoints, `FINDING_INCOMPLETE`, `PAGING_LOOP` and
`REPORT_EMPTY` answers are classed the same way, skip the repeated-failure
guard in `Loop`, and are `failed` (not `uncertain`) in the request runtime
because the controller returned them before touching any store. Reads of the
evidence stores (`finding_record op=query`, `finding_report format=list`,
`engagement_status`) are `:read` effects (`Dispatch.read_only?`): never
fenced as repeats, never replay-denied.

The evidence contract is strict but never lossy. `finding_record` reports
every gap in one answer (`missing`, `invalid` with the accepted value, e.g.
the CVSS score the vector computes to) and keeps the payload as a host-owned
draft (`PWN::Triage::Findings.drafts`, `~/.pwn/finding_drafts.jsonl`); the
retry carries `id=<draft_id>` plus only the missing fields, `op=query`
returns `{findings:, drafts:}`, and the PROGRESS ledger shows each open draft
with what it lacks and the exact next call. Without this a 32k local model
rediscovers the twelve-field contract one `ArgumentError` per hop, loses the
finding each time, and the deliverable never gets its first row. The ledger counts a recorded row
by the operation that succeeded (a 3 KB row is spilled to an artifact whose
preview may lose any field), and `finding_report` renders the active
engagement by default, refusing with `REPORT_EMPTY` (nothing written) when
that engagement has no rows while the store holds findings elsewhere.

Completion is the request's own signal. Once every clause the checklist
derives from the request is satisfied on the host — deliverable written,
findings recorded, named hosts probed, no gap from the last evidence check —
`Progress.finish_steer!` appends one `[pwn-ai] COMPLETE` notice asking for
the final answer and, when the request names a deliverable, from the third
such tool batch on every third hop answers without tools (`tool_choice:
'none'`). A request with only host clauses never completes this way, an
assessment without a deliverable is never forced, and `may_finalize?` still
judges the answer.
Without it mission e865f037 held its finished PDF for five more hours.

Two more host-side guards keep a long mission alive and moving. A truncated
provider stream (`Ollama incomplete native stream … missing terminal done
frame`, a reset mid-reply) is transient in `HttpRetry.retryable?`, so both
retry layers resend the payload instead of letting the exception end the
run. And because the history keeps only `history_keep_tool_pairs` tool
pairs, `Progress.paging_redirect` answers the (keep_pairs+1)th
`artifact_read` page of one source with a `PAGING_LOOP` redirect to
`artifact_grep` / a script / one larger span — paging a 50 KB file in 1 KB
steps can never assemble the whole, and one mission spent 231 hops trying.

## 3. The mission efficiency loop

Record. `PWN::AI::Agent::Metrics.mission_begin!` installs per-mission
counters when `Loop.run` admits a top-level request (nested critic and swarm
loops add to the parent's counters and never write their own row).
`call_engine` counts provider hops, `record_metrics` counts tool calls and
tool names, `publish_usage` counts tokens. `Metrics.mission_close!` writes
one JSON row to `~/.pwn/logs/mission_metrics.jsonl` from the `ensure` of
`Loop.run`: request (first 200 chars), request class, intent, engine,
elapsed seconds, hops, tool calls, tokens, tools, outcome status and
`success` (true only for a host-verified `complete`, nil when cancelled,
false otherwise). The flag `ai.agent.mission_ledger: false` disables it.

Classify. `Metrics.request_class` labels a request by its intent plus the
two toolsets `Registry.rank` puts first for its text (for example
`act/net+pwn`). Only missions of one class are compared, so an hour-long
exploit campaign never skews the numbers of a two-minute lookup.

Measure. `Metrics.mission_trend(request_class:)` compares the newest six
missions of a class with the six before them: median elapsed, hops, tool
calls and tokens, plus the host-verified completion rate. A dimension
regresses when its median is more than 25% worse; completion regresses when
the rate drops by 0.15 or more. Both windows need at least four rows, and
cancelled missions are excluded. `Metrics.scoreboard[:missions]` summarises
the newest twenty missions across classes.

Steer. `PromptBuilder` injects a MISSION PRIORS block into every full prompt
(acting requests; thin greeting, recall and how-to prompts never carry it)
once a class has three host-verified completions: typical cost (hops, tool calls,
seconds), the tools the cheapest completions used most, and the tool that
most often appeared in missions of that class that did not complete. It is
advisory evidence in the dynamic (uncached) part of the prompt; the request
stays the only goal, and `ai.agent.mission_priors: false` removes it.

Correct. `Learning::Learning.rsi_tick` now evaluates the trend of the
current mission class after the ESR comparison. A regression writes the
outcome `RSI mission efficiency regressed` (success false, tags `rsi`,
`efficiency` and the regressed dimensions, details with both windows). That
outcome surfaces under RECENT FAILURES in the next prompts' LEARNING block
and in `Learning.stats`, so the agent and the operator both see that
requests of that class are getting slower or failing more, and nightly
curriculum reviews it with the other failed outcomes.

Observe. `tail ~/.pwn/logs/mission_metrics.jsonl`,
`PWN::AI::Agent::Metrics.mission_trend(request_class: 'act/net+pwn')`,
`PWN::AI::Agent::Metrics.scoreboard`, `PWN::AI::Agent::Learning::Learning.outcomes(success: false)`.

## 4. Limits

The class label is coarse by design; a class with fewer than four missions
per window reports no regression. The ledger records what the host observed,
not what the model claimed: a `complete` row means the world-check passed.
Priors are correlational (tools used by cheap completions), so they are
offered as evidence rather than as a plan. Iteration budgets and provider
timeouts are not yet tuned from the ledger; that is the next measurable
step, and the data for it is now being collected.
