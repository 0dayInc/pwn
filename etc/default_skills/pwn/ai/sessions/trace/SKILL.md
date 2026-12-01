---
name: pwn-ai-sessions-trace
description: Drive PWN::AI::Sessions::Trace from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::AI::Sessions::Trace
  source: pwn/ai/sessions/trace.rb
---

# PWN::AI::Sessions::Trace

Recorded, redacted evidence, not a promise of deterministic LLM output.

## When to use

Call `PWN::AI::Sessions::Trace` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/ai/sessions/trace.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::AI::Sessions::Trace.help
PWN::AI::Sessions::Trace.append(opts)
```

## Public methods

- `append`
- `replay`
- `read`
- `rerun`
- `authors`
- `help`

## Source

`pwn/ai/sessions/trace.rb`

## Verification

`PWN::AI::Sessions::Trace.respond_to?(:append)` after the
module is loaded. Read the source for parameter names.
