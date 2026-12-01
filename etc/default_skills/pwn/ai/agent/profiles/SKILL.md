---
name: pwn-ai-agent-profiles
description: Drive PWN::AI::Agent::Profiles from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::AI::Agent::Profiles
  source: pwn/ai/agent/profiles.rb
---

# PWN::AI::Agent::Profiles

Immutable per-request provider routing; never changes provider defaults.

## When to use

Call `PWN::AI::Agent::Profiles` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/ai/agent/profiles.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::AI::Agent::Profiles.help
PWN::AI::Agent::Profiles.help(opts)
```

## Public methods

- `authors`
- `help`

## Source

`pwn/ai/agent/profiles.rb`

## Verification

`PWN::AI::Agent::Profiles.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
