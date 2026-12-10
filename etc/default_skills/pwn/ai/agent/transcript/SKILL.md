---
name: pwn-ai-agent-transcript
description: Drive PWN::AI::Agent::Transcript from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::AI::Agent::Transcript
  source: pwn/ai/agent/transcript.rb
---

# PWN::AI::Agent::Transcript

The provider message Array of one request is an append-only transcript. Between two compactions nothing above the newest message changes, so a local engine's KV cache and the hosted prefix caches serve every hop and a hop costs only the tokens that are new. When the projected prompt would reach Result.budget_tokens the oldest span is replaced by ONE summary — written by the model, folded deterministically when the engine cannot — while the newest groups stay verbatim. The replaced span is written to ~/.pwn/artifacts/transcripts/<session>/compaction-<n>.jsonl first, so nothing is lost and artifact_grep can reach it.

## When to use

Call `PWN::AI::Agent::Transcript` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/ai/agent/transcript.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::AI::Agent::Transcript.help
PWN::AI::Agent::Transcript.prepare!(opts)
```

## Public methods

- `prepare!`
- `compaction_reason`
- `projected_tokens`
- `compact!`
- `summary_message?`
- `current`
- `reset!`
- `authors`
- `help`

## Source

`pwn/ai/agent/transcript.rb`

## Verification

`PWN::AI::Agent::Transcript.respond_to?(:prepare!)` after the
module is loaded. Read the source for parameter names.
