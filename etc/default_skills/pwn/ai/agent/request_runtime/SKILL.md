---
name: pwn-ai-agent-requestruntime
description: Drive PWN::AI::Agent::RequestRuntime from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::AI::Agent::RequestRuntime
  source: pwn/ai/agent/request_runtime.rb
---

# PWN::AI::Agent::RequestRuntime

Connect request-scoped routing, evidence context and replay records.

## When to use

Call `PWN::AI::Agent::RequestRuntime` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/ai/agent/request_runtime.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::AI::Agent::RequestRuntime.help
PWN::AI::Agent::RequestRuntime.help(opts)
```

## Public methods

- `authors`
- `help`

## Source

`pwn/ai/agent/request_runtime.rb`

## Verification

`PWN::AI::Agent::RequestRuntime.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
