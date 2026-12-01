---
name: pwn-ai-capability
description: Drive PWN::AI::Capability from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::AI::Capability
  source: pwn/ai/capability.rb
---

# PWN::AI::Capability

Operator-approved capability elevation (never auto-sudo).

## When to use

Call `PWN::AI::Capability` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/ai/capability.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::AI::Capability.help
PWN::AI::Capability.request(opts)
```

## Public methods

- `request`
- `grantable_caps`
- `authors`
- `help`

## Source

`pwn/ai/capability.rb`

## Verification

`PWN::AI::Capability.respond_to?(:request)` after the
module is loaded. Read the source for parameter names.
