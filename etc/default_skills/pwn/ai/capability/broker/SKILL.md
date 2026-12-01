---
name: pwn-ai-capability-broker
description: Drive PWN::AI::Capability::Broker from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::AI::Capability::Broker
  source: pwn/ai/capability/broker.rb
---

# PWN::AI::Capability::Broker

Bounded, peer-authenticated client; never starts or elevates the helper.

## When to use

Call `PWN::AI::Capability::Broker` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/ai/capability/broker.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::AI::Capability::Broker.help
PWN::AI::Capability::Broker.request(opts)
```

## Public methods

- `request`
- `authors`
- `help`

## Source

`pwn/ai/capability/broker.rb`

## Verification

`PWN::AI::Capability::Broker.respond_to?(:request)` after the
module is loaded. Read the source for parameter names.
