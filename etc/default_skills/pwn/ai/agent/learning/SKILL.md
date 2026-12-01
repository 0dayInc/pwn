---
name: pwn-ai-agent-learning
description: Drive PWN::AI::Agent::Learning from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::AI::Agent::Learning
  source: pwn/ai/agent/learning.rb
---

# PWN::AI::Agent::Learning

Lesson store for the agent.

## When to use

Call `PWN::AI::Agent::Learning` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/ai/agent/learning.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::AI::Agent::Learning.help
PWN::AI::Agent::Learning.help(opts)
```

## Public methods

- `authors`
- `help`

## Source

`pwn/ai/agent/learning.rb`

## Verification

`PWN::AI::Agent::Learning.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
