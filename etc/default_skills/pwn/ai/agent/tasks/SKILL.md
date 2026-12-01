---
name: pwn-ai-agent-tasks
description: Drive PWN::AI::Agent::Tasks from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::AI::Agent::Tasks
  source: pwn/ai/agent/tasks.rb
---

# PWN::AI::Agent::Tasks

Agent jobs that call tools. These are not the tool clients.

## When to use

Call `PWN::AI::Agent::Tasks` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/ai/agent/tasks.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::AI::Agent::Tasks.help
PWN::AI::Agent::Tasks.help(opts)
```

## Public methods

- `authors`
- `help`

## Source

`pwn/ai/agent/tasks.rb`

## Verification

`PWN::AI::Agent::Tasks.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
