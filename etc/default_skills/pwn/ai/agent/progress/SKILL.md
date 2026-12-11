---
name: pwn-ai-agent-progress
description: Drive PWN::AI::Agent::Progress from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::AI::Agent::Progress
  source: pwn/ai/agent/progress.rb
---

# PWN::AI::Agent::Progress

Host-owned record of what a mission has already done. It is rebuilt from tool dispatches, never from model prose, and re-injected after history compaction so a model with a short context does not rediscover the target from scratch once its earlier tool results are gone.

## When to use

Call `PWN::AI::Agent::Progress` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/ai/agent/progress.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::AI::Agent::Progress.help
PWN::AI::Agent::Progress.begin!(opts)
```

## Public methods

- `begin!`
- `current`
- `note!`
- `paging_redirect`
- `note_unmet!`
- `block`
- `inject!`
- `tail_notice`
- `trim_bounced_reply!`
- `note_thinking!`
- `checklist`
- `complete?`
- `issue_work`
- `coverage`
- `note_meaning!`
- `note_environment!`
- `review_notice!`
- `handoff`
- `resume_from!`
- `finish_steer!`
- `take_final_hop!`
- `task_line`
- `reset!`
- `authors`
- `help`

## Source

`pwn/ai/agent/progress.rb`

## Verification

`PWN::AI::Agent::Progress.respond_to?(:begin!)` after the
module is loaded. Read the source for parameter names.
