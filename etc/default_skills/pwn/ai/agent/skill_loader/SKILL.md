---
name: pwn-ai-agent-skillloader
description: Drive PWN::AI::Agent::SkillLoader from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::AI::Agent::SkillLoader
  source: pwn/ai/agent/skill_loader.rb
---

# PWN::AI::Agent::SkillLoader

Retrieval-augmented skills for a request. Before the first provider hop the harness ranks every SKILL.md under ~/.pwn/skills against the original operator request (lexical BM25 over name, description, trigger lines, headings and the body head), loads the best procedure skills and the best PWN module skills into a budgeted TASK SKILLS prompt block, and records which skills rode along in the mission ledger. Completed missions feed back as priors: a skill that keeps riding on completions of requests like this one ranks up, one that rides on failures ranks down and surfaces as an RSI review lesson. The loaded text is advisory procedure; the original operator request stays the only goal and skills_recall / skill_view still work for anything the budget trimmed.

## When to use

Call `PWN::AI::Agent::SkillLoader` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/ai/agent/skill_loader.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::AI::Agent::SkillLoader.help
PWN::AI::Agent::SkillLoader.rank(opts)
```

## Public methods

- `rank`
- `load`
- `note_loaded!`
- `loaded`
- `reset!`
- `priors`
- `review_candidates`
- `tokens`
- `query_tokens`
- `authors`
- `help`

## Source

`pwn/ai/agent/skill_loader.rb`

## Verification

`PWN::AI::Agent::SkillLoader.respond_to?(:rank)` after the
module is loaded. Read the source for parameter names.
