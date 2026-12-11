# pwn-ai Mission State and Resilience Implementation Plan

> **For Hermes:** implement task-by-task; each task has its spec target and a focused run. Gate is `bundle exec rake` (frozen bundler, private TMPDIR).

**Goal:** Make pwn-ai finish long, complicated tasks autonomously by giving the loop a durable, host-checked model of the mission (effects, meaning, environment), a context budget that follows the engine, a progress-rate review, and exits that never lose six hours of work — generically, for any task, not for one domain.

**Architecture:** `PWN::AI::Agent::Progress` grows from a web-shaped ledger (URLs, findings, reports) into the mission state: host-recorded *effects* for any protocol (remote hosts, process control, deployed files), model-written *meaning* through a core tool (`progress_note`: strategy, milestone, fact, blocker — a milestone counts only when it points at an effect), host-promoted *environment facts* (a repeated error line becomes a standing fact), persisted every call and summarised into a handoff when a run ends without a final. `PWN::AI::Agent::Result` sizes the inline/history budget from a per-provider window table for hosted engines as it already does for local ones. `Loop` consults the state for a review notice when progress stalls and for the handoff on exceptions. No new keyword goals, no budget aborts, nothing harness-invented on the model wire beyond the ledger block.

**Tech Stack:** Ruby 4.0 (`/opt/pwn`), RSpec (`spec/`), RuboCop, `PWN::AI::ModuleSkills` regen for `etc/default_skills`.

**Evidence this answers (two debug logs):** 97c7c849 (web pentest, local engine, 3.5 h): ledger decision lines trimmed, PDF from another session's findings, `finding_record` never called. d1a4a757 (ssh/display task, grok, 6 h): 2033 tool calls, 41× the same ssh stderr, 19× `/tmp` denied, 183 remote `ps` probes, 33 reads of one file, 49 `skills_recall`, 18/18 empty `session_recall`, 90 pixel-dump "vision" scripts, PROGRESS block with `targets=[]`, OAuth 400 at hop 1476 → `final_chars=0`, root processes left on the remote host.

---

## Phase A — Mission state (Progress)

### Task A1: Generic effects — remote hosts, process control, deployed files
**Files:** Modify `lib/pwn/ai/agent/progress.rb` (`begin!`, `note!`, `history_parts`, `request_targets`, help). Test: `spec/lib/pwn/ai/agent/progress_mission_state_spec.rb` (new).
- `REMOTE_CLIENT_RX`: `ssh|scp|sftp|rsync|nc|ncat|telnet|ping|mosh|psql|mysql|redis-cli|smbclient` → authority (`user@host`, `host:path`, bare host after options). Ledger `remote_hosts: { host => { calls:, tools: Set, seq: } }`; `hosts` gains the host.
- `PROCESS_RX`: `kill|pkill|killall|systemctl (stop|start|restart)|service X (stop|start)|nohup|setsid|daemon|& at segment end` → `processes: [{ host:, verb:, target:, sudo:, seq: }]` capped at 60.
- `DEPLOY_RX`: `scp … host:path`, `rsync … host:path`, `ssh host 'cat > path' | tee path` → `deployed: { host => Set[path] }`.
- `request_targets`: also `user@host` and `` `host` `` named with a connection cue (`ssh`, `host`, `server`, `machine`) so the checklist gets "<host> probed".
- Block lines (history): `- remote hosts reached: node-a (ssh×612 scp×17)`, `- deployed on remote hosts: node-a:/opt/app/agent.py`, `- processes acted on: [stopped supervisor on node-a (sudo)] [started python3 agent.py on node-a]`.
- Spec: feed the d1a4a757-shaped commands (synthetic hosts/paths), assert rows, block lines, checklist target.

### Task A2: Meaning — `progress_note` core tool
**Files:** Create `lib/pwn/ai/agent/tools/progress_note.rb`; modify `lib/pwn/ai/agent/registry.rb` (`CORE_TOOLS`), `lib/pwn/ai/agent/progress.rb` (`note_meaning!`, render), `lib/pwn/ai/agent/dispatch.rb` effect table if needed. Test: `spec/lib/pwn/ai/agent/tools/progress_note_spec.rb` (new).
- ops: `strategy(text)`, `milestone(text, evidence)`, `fact(text)`, `blocker(text, resolved)`.
- `evidence` must name an effect the ledger holds (a host, a written/deployed path, a pid, an endpoint, a tool_call id); otherwise the milestone is stored as `claim: true` and rendered "(claimed, no evidence)".
- Ledger `meaning: { strategy: {text:, at_calls:}, milestones: [], facts: [], blockers: [] }` with caps (8/12/6). Rendered as decision rows: `- strategy (set at call 412): …`, `- milestones: … `, `- facts: …`, `- blockers: …`.
- Tool result returns the updated rows so the model sees what the host accepted.

### Task A3: Environment contract and fact promotion
**Files:** Modify `lib/pwn/ai/agent/progress.rb` (`note_environment!`, `note_error!` in `note!`), `lib/pwn/ai/agent/loop.rb` (call `note_environment!` after `Progress.begin!` with sandbox facts). Test: in `progress_mission_state_spec.rb`.
- `environment: { facts: [], errors: Hash[norm_line => count] }`.
- Failure results: first stderr line normalised (digits → `#`, long paths kept, quotes stripped) → `errors[line] += 1`; at 2 → promoted to `facts` as `"repeated error ×N: <line> — change the approach, not the retry"`. Block line `- environment: … ` (p: 2.5).
- Loop passes what it knows: workspace root (`PWN::AI::Agent::RequestRuntime#workspace` or the artifact root), sandbox write roots, shell name, default tool timeout, toolset size.

### Task A4: Persistence and recall of runs without a final
**Files:** Modify `lib/pwn/ai/agent/progress.rb` (`persist!`, `MISSIONS_DIR = ~/.pwn/missions`, `handoff`), `lib/pwn/ai/sessions.rb` (`recall` includes `notice` rows starting with `HANDOFF_MARK`), `lib/pwn/ai/agent/loop.rb` (rescue path). Test: `spec/lib/pwn/ai/agent/progress_handoff_spec.rb` (new), `spec/lib/pwn/ai/sessions_recall_handoff_spec.rb` (new).
- `persist!` every `note!` (JSON of counts, hosts, written, deployed, processes, meaning, environment, strategy) to `~/.pwn/missions/<session_id>.json`; `Progress.resume_from!(session_id:)` reloads meaning/environment when `OpenGoal.resume?`.
- `handoff(error:)` renders: request, what was done (counts, hosts, files, deployed, processes incl. "left running"), strategy/milestones/facts/blockers, the error class, and `resume: say "continue"`.

## Phase B — Context from the engine

### Task B1: Hosted windows
**Files:** Modify `lib/pwn/ai/agent/result.rb` (`HOSTED_WINDOWS`, `window_tokens`, `output_tokens`), `spec/lib/pwn/ai/agent/result_spec.rb`.
- `HOSTED_WINDOWS = { grok: 256_000, openai: 128_000, anthropic: 200_000, gemini: 1_000_000, deepseek: 128_000, mistral: 128_000, openrouter: 128_000, huggingface: 32_768 }`; override `ai.providers.<engine>.context_window`; `output_tokens` for hosted = `max_tokens` or 8_192.
- `evidence_limit`, `calibrate!`, `token_limit` then apply to hosted engines.

### Task B2: Pairs scale with the window
**Files:** Modify `lib/pwn/ai/agent/result.rb` (`history_pairs` public), `lib/pwn/ai/agent/loop.rb` (`compact_history!` default), `spec/lib/pwn/ai/agent/result_spec.rb`, `spec/lib/pwn/ai/agent/loop_spec.rb:1516`.
- `history_pairs`: configured, else 24 at ≥128k, 12 at ≥64k, else 6.

### Task B3: Compaction keeps facts
**Files:** Modify `lib/pwn/ai/agent/loop.rb` (`spill_tool_body` stub carries exit code, first line, paths), spec in `loop_spec.rb` near `shrinks tool bodies`.

## Phase C — Review on stalled progress

### Task C1: `Progress.review_notice!`
**Files:** Modify `lib/pwn/ai/agent/progress.rb` (`REVIEW_AFTER_CALLS = 40`, `progress_marks`, `review_notice!`), `lib/pwn/ai/agent/loop.rb` (`steer_final!` also calls `review_notice!`). Test: `spec/lib/pwn/ai/agent/progress_review_spec.rb` (new).
- A "mark" is any new milestone, fact, blocker change, written/deployed file, new remote host or new endpoint. When `tools_total - last_mark_calls >= REVIEW_AFTER_CALLS` (and once per stall), append one user message `[pwn-ai] REVIEW: N tool calls since the last milestone or new fact. Before the next action, call progress_note(op: 'strategy', text: '<approach> | evidence it works: … | cheaper alternative: …').` The next `progress_note strategy` resets the stall; no abort, no tool_choice change.

## Phase D — Resilient exits

### Task D1: Handoff instead of a bare exception after work happened
**Files:** Modify `lib/pwn/ai/agent/loop.rb` (`run` rescue StandardError). Test: `spec/lib/pwn/ai/agent/loop_handoff_spec.rb` (new).
- When `tools_called.positive?` and not nested: `txt = Progress.handoff(error: e)`; `append_session(role: 'notice', content: txt)`; `debug_final_text!`; keep `OpenGoal` for `continue`; return `txt` instead of raising for provider errors (`PWN::AI::HttpRetry.denial_status`, `OAuthError`, `RestClient` 4xx/5xx, timeouts). Errors before any tool call keep raising (plan-stage denial semantics unchanged).

### Task D2: Fallback engine recorded, not attempted mid-flight
- The handoff names `Metrics.routing` alternatives; `continue` with `/model <engine>` resumes. (Switching engines mid-run is out of scope: the message array lives in `run_turn`.)

## Phase G — Intent from structure

### Task G1: Imperative structure wins over "how to"
**Files:** Modify `lib/pwn/ai/agent/loop.rb` (`request_intent`), `spec/lib/pwn/ai/agent/loop_spec.rb` intent examples.
- ≥2 numbered steps, `user@host`, `ssh`/`scp`, a key path or a deliverable path → `:act` before `HOWTO_RX`.

## Later phases (not in this pass)
- E: image tool (local VLM / engine image input), remote framebuffer capture helper, host-side structured summaries of long results.
- F: semantic ranking for `skills_recall`/`memory_recall`, per-binary learned timeouts, engine fallback mid-run.

## Validation
- Focused: `bundle exec rspec spec/lib/pwn/ai/agent/progress*_spec.rb spec/lib/pwn/ai/agent/tools/progress_note_spec.rb spec/lib/pwn/ai/agent/result_spec.rb spec/lib/pwn/ai/agent/loop_handoff_spec.rb spec/lib/pwn/ai/sessions_recall_handoff_spec.rb spec/lib/pwn/ai/agent/loop_spec.rb`
- `bundle exec rubocop`; `PWN::AI::ModuleSkills.refresh!` → drift 0; `bundle exec rake` (background, frozen bundler).
- Replay: feed the two debug logs' dispatch streams through `Progress.note!` and read the block (research scratch, not committed).

## Risks
- `CORE_TOOLS` grows by one schema (~400 bytes per hop).
- Hosted window table may overstate a model's real window; `ai.providers.<engine>.context_window` overrides; `calibrate!` backs off on overflow.
- Returning a handoff instead of raising changes the contract for provider errors mid-run; errors before the first tool keep raising.

---

## Implementation status (2026-12-09)

Done in this pass, all under `lib/`, `spec/`, `documentation/`, `etc/default_skills/`:

- A1 `Progress`: `REMOTE_CLIENT_RX`/`remote_calls` (ssh, scp, sftp, rsync, mosh, telnet, nc, psql, mysql, …; option values skipped; `VAR="ssh …"; $VAR host` expanded), `deployed_paths` (copy destinations, redirects/tee inside a remote shell or its heredoc), `process_actions` (process stop verbs, systemctl/service verbs, nohup/setsid, `cmd &`, `sudo` noted, interpreter + script label), `request_targets` (login `user@host`, backticked/quoted host cues; e-mail addresses excluded). Effects are recorded only from successful calls. Block rows: `remote hosts reached`, `deployed on remote hosts`, `processes acted on`.
- A2 `progress_note` (core tool, toolset `memory`, `STORE_TOOLS` effect): `Progress.note_meaning!` with `MEANING_OPS`, caps 8/12/6, `evidence_known?` against hosts, written/deployed paths, process targets, endpoints, reports; claims rendered as such; a hint row after `MEANING_HINT_AFTER` calls without any meaning.
- A3 `note_environment!` (Loop passes workspace, shell, default shell deadline at `begin_progress!`), `note_error!` + `failure_line` (digits folded; promoted at `ERROR_PROMOTE_AT = 2`), block row `- environment:`. The block is injected from the first tool call whenever it carries environment facts or meaning (`standing_facts?`).
- A4 `persist!` after every call to `~/.pwn/progress/<session_id>.json` (`MISSIONS_DIR`; `~/.pwn/missions` belongs to `Mission`), `handoff(error:)`, `resume_from!` on `OpenGoal.resume?`; `Sessions.recall` includes `notice` rows.
- B1/B2 `Result::HOSTED_WINDOWS` (openai 128k, anthropic 200k, gemini 1M, grok 131_072 — conservative; `ai.providers.<engine>.context_window` / `max_tokens` override), `HOSTED_EVIDENCE_MAX = 12_000` (metered APIs re-send kept results every hop), `Result.keep_pairs` (8 / 6 / 4 by window; `history_keep_tool_pairs` retired to nil via schema 27 + `RETIRED_TUNING_DEFAULTS`). B3 dropped: `spill_tool_body` already keeps a 2 KB head + 1 KB tail; pairs that age out entirely are now covered by the ledger rows.
- C1 `review_notice!` (`REVIEW_AFTER_CALLS = 40`; marks = new host/endpoint/file/deployment/process/finding/report or a meaning row; one notice per stall; a `strategy` note clears it) wired into `steer_final!` with a `REVIEW` TASK row.
- D1 `Loop.handoff_or_raise!`: after tool work, a provider failure (`HttpRetry.denial_status`/`retryable?`, RestClient/Net/OpenSSL/OAuth/Auth errors, socket/timeouts, HTTP 4xx/5xx text) returns the handoff and saves it as a session `notice`; a harness defect saves the notice and re-raises; nothing changes before the first tool call. D2 not done (no mid-run engine switch).
- G1 `act_structure?` (`ACT_TARGET_RX` + `ACT_VERB_RX`, ≥2 clauses, ≥40 chars) keeps a phrased act out of `:howto`, so OpenGoal/Mission bookkeeping and introspection apply.

Specs: `spec/lib/pwn/ai/agent/progress_mission_state_spec.rb`, `spec/lib/pwn/ai/agent/loop_handoff_spec.rb`, `spec/lib/pwn/ai/agent/tools/progress_note_spec.rb` (the gemspec requires one spec per lib file); updates to `result_spec.rb`, `registry_spec.rb`, `providers/anthropic_spec.rb` (core-tool index by name, not position), `spec/lib/pwn/config/migrate_retired_tuning_spec.rb`, `spec/support/sandbox.rb` (`Progress::MISSIONS_DIR` sandboxed). The `sessions_recall_handoff_spec.rb` named above is covered inside `loop_handoff_spec.rb`; the debug-log replay stayed research-only.
