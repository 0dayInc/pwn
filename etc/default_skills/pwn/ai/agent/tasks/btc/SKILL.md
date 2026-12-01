---
name: pwn-ai-agent-tasks-btc
description: Drive PWN::AI::Agent::Tasks::BTC from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::AI::Agent::Tasks::BTC
  source: pwn/ai/agent/tasks/btc.rb
---

# PWN::AI::Agent::Tasks::BTC

This module is an AI agent designed to analyze Bitcoin blockchain information. It provides insights and summaries based on the latest block data retrieved from a Bitcoin node using `PWN::Blockchain::BTC.get_latest_block`.

## When to use

Call `PWN::AI::Agent::Tasks::BTC` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/ai/agent/tasks/btc.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::AI::Agent::Tasks::BTC.help
PWN::AI::Agent::Tasks::BTC.analyze(opts)
```

## Public methods

- `analyze`
- `authors`
- `help`

## Source

`pwn/ai/agent/tasks/btc.rb`

## Verification

`PWN::AI::Agent::Tasks::BTC.respond_to?(:analyze)` after the
module is loaded. Read the source for parameter names.
