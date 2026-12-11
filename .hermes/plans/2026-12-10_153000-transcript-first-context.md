# Transcript-first, prefix-stable context — Implementation Plan

> **For Hermes:** implement task by task in `/opt/pwn`; gate is `BUNDLE_FROZEN=true bundle exec rake` + whole-tree rubocop.

**Goal:** Let pwn-ai finish long autonomous requests in hundreds of hops instead of thousands, and make each hop cost only the tokens that are new, on any engine.

**Architecture:** The provider message array becomes an append-only transcript. Nothing above the newest message changes between two compaction events, so Ollama's KV cache and the hosted prefix caches serve every hop. Compaction happens only when the projected prompt would exceed the window budget; it replaces the oldest span with ONE model-written summary (deterministic fold as fallback) and keeps the recent tail verbatim. Tool results are sized to the free window (25% per result, 4–64 KB, head+tail when larger) instead of to a fixed count of retained pairs; `artifact_read` honours the requested length up to that cap. Per-hop usage (prefill/decode seconds, cached tokens) is logged so cache reuse is measured.

**Tech stack:** Ruby, RSpec, existing `PWN::AI::Agent::{Loop,Result,Progress}`; new `PWN::AI::Agent::Transcript`.

---

## Evidence (why)

Run `62c227fa` (ollama, 32k window, 26.4 h, still running): 5,649 hops, 96.4 M prompt tokens prefilled, 75% of tool calls re-read the model's own output (3,217 shell `cat`/`sed`/`grep` of its note files, 958 `artifact_read`, 143 `artifact_grep`), 52% of shell results spilled at an 8 KB inline cap, pages of 2.4 KB. Causes in code:

- `Loop.refresh_history!` → `compact_history!` every hop keeps the last `Result.keep_pairs` (6) tool pairs and deletes the rest; `spill_tool_history!` re-truncates kept results as they age.
- `Progress.inject!` inserts a per-hop-changing PROGRESS block at index 2 (right after the request): the prompt prefix differs on every hop → no KV/prefix cache reuse. Measured locally: append-only hop 17 s vs changed-head hop 130 s (same content, qwen2.5:7b CPU).
- `Result.evidence_limit` divides the free window by `keep_pairs`; `page_length` derives from it.

## Invariants

1. Prefix stability: between compactions the harness only appends to `messages`; it never inserts, removes or rewrites an earlier message. Harness notices (PROGRESS, steers, nudges) are appended at the tail.
2. Nothing is lost: the evicted span is written verbatim to `~/.pwn/artifacts/transcripts/<session>/compaction-<n>.jsonl` and named in the summary message.
3. Tool pairs are never split: a compaction cut lands on a group boundary (assistant with tool_calls + its tool results).
4. The original request stays the only model-facing goal; summaries restate work and evidence, never a new goal.

## Tasks

### Task 1: Result budget — free window, inline share, pages, head+tail spill
Files: `lib/pwn/ai/agent/result.rb`, `spec/lib/pwn/ai/agent/result_spec.rb`
- Add `INLINE_SHARE = 0.25`, `INLINE_MIN = 4_096`, `INLINE_MAX = 65_536`; `HOSTED_EVIDENCE_MAX` becomes `INLINE_MAX`.
- Public `free_chars` = `((window − output_tokens) × cpt × WINDOW_SAFETY) − fixed`, ×0.8 per overflow (as today), never negative.
- Public `budget_tokens` = `((window − output_tokens) × WINDOW_SAFETY).floor` (0 when the window is unknown).
- `evidence_limit` = `(free_chars × INLINE_SHARE).floor.clamp(INLINE_MIN, INLINE_MAX)` (0 for an unknown window, as today).
- `page_length` = `((token_limit − 448) × 2 / 3).clamp(256, INLINE_MAX)`.
- `spill_summary` carries `preview` (head, 60% of the excerpt room) and `tail` (30%), plus `lines`; excerpt room = `token_limit − 1_024` clamp ≥ 64.
- `calibrate!` also stores `state[:chars]` (payload chars of the measured prompt) for projection.
- `keep_pairs` and `history_tool_max_chars` stay (emergency shrink only); help text updated.
- Spec: rewrite the budget examples (3_989 etc.) for the new formula; add head+tail and page assertions.

### Task 2: Transcript module
Files: create `lib/pwn/ai/agent/transcript.rb`, `spec/lib/pwn/ai/agent/transcript_spec.rb`; `lib/pwn/ai/agent.rb` (require) if the directory is not auto-required.
- `Transcript.prepare!(messages:, summarizer:, session_id:)` → `compact!` when `needs_compaction?`.
- `needs_compaction?(messages:)`: projected tokens ≥ `Result.budget_tokens`, or an overflow was recorded since the last check. Projection = `budget[:tokens] + (chars_now − budget[:chars]) / cpt`, or `chars_now / cpt` before the first measurement (plus a 40%-of-window fixed assumption, as `evidence_limit` does).
- `compact!(messages:, summarizer:, session_id:, tail_share: 0.3, force: false, reason:)`:
  head = leading system messages + first user message (+ swallow an existing `CONTEXT SUMMARY` message into the new summary input); tail = newest groups up to `free_chars × tail_share`, cut on a group boundary, at least the last group; span = the rest (nothing to do when empty unless `force`, then fold the tail bodies).
  summary = `summarizer.call(system:, user:)` → validated (non-empty, ≤ `free_chars × 0.15`), else `fold(span)`; always prepend the previous summary text and append `Progress.block`.
  Write the span to the transcripts dir; replace with `{ role: 'user', content: "#{SUMMARY_MARK} ..." }`; run the orphan repair; record `{ compactions:, last_reason:, bytes_evicted: }` in `Thread.current[:pwn_transcript]`.
- Help/authors per repo conventions.

### Task 3: Loop wiring
Files: `lib/pwn/ai/agent/loop.rb`, `spec/lib/pwn/ai/agent/loop_spec.rb`, `spec/lib/pwn/ai/agent/loop_mission_memory_spec.rb`
- `refresh_history!`: `Transcript.prepare!` instead of `compact_history!` + `Progress.inject!`; then append `Progress.tail_notice` when it returns text.
- Summarizer lambda: `->(system:, user:) { call_engine(messages: [{role:'system',…},{role:'user',…}], tools: nil) }` returning the assistant text; exceptions → nil (fold).
- Blip path and refusal shrink keep `compact_history!` (emergency, prefix stability irrelevant there).
- `publish_usage` records hop stats in `Thread.current[:pwn_last_hop_stats]` (prompt/completion tokens, prefill_s, decode_s, cached_tokens from Ollama `prompt_eval_duration`/`eval_duration`, OpenAI/Grok `prompt_tokens_details.cached_tokens`, Anthropic `cache_read_input_tokens`); `debug_provider_hop` prints them.
- Update the source-text spec "compacts tool history for every engine" to assert `Transcript.prepare!` in `run` and `compact_history!` still on the blip path.

### Task 4: Progress tail notice
Files: `lib/pwn/ai/agent/progress.rb`, `spec/lib/pwn/ai/agent/progress_spec.rb`
- `Progress.tail_notice` returns `block` only when the decision lines' signature changed since the last notice (or on the first eligible call); `inject!` stays as is for callers/tests but is no longer on the hop path.
- `paging_redirect` default limit decouples from `keep_pairs` (`PAGE_RUN_LIMIT`).

### Task 5: Prompt guidance
Files: `lib/pwn/ai/agent/prompt_builder.rb`
- Static CONTEXT paragraph: history is retained until the window fills, then summarised by the model; working memory via `progress_note`, not scratch files; independent commands may be batched; large results arrive inline up to the budget with head/tail beyond.

### Task 6: Docs, skills, gate
Files: `documentation/pwn-ai-Agent.md`, `documentation/Configuration.md`, `etc/default_skills/**` (via `PWN::AI::ModuleSkills.refresh!`), pwn-codebase skill references.
- Describe the transcript policy, the CONTEXT SUMMARY message, the transcripts dir, the hop stats line, the new budget semantics of `history_keep_tool_pairs` (emergency only) and `artifact_max_tokens`.
- `ModuleSkills.refresh!` + `drift` zero; `BUNDLE_FROZEN=true bundle exec rake`; whole-tree rubocop.

## Verification
- `bundle exec rspec spec/lib/pwn/ai/agent/transcript_spec.rb spec/lib/pwn/ai/agent/result_spec.rb spec/lib/pwn/ai/agent/loop_spec.rb spec/lib/pwn/ai/agent/progress_spec.rb` green.
- Prefix-stability spec: feed 20 hops under budget through `Transcript.prepare!` and assert `messages[0...-1]` is byte-identical before and after each call.
- Full gate green; `ModuleSkills.drift` `{missing: [], stale: [], orphans: []}`.

## Risks / tradeoffs
- A model-written summary costs one extra hop per compaction (rare: once per window fill); the fold fallback keeps the run alive when the engine fails.
- Hosted engines re-send a longer transcript per hop; prompt caching makes cached tokens cheap, and compaction bounds the prompt at `budget_tokens`.
- Operators who tuned `history_keep_tool_pairs` keep an emergency knob, not a retention policy; documented.
