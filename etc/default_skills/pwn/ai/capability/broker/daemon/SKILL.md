---
name: pwn-ai-capability-broker-daemon
description: Drive PWN::AI::Capability::Broker::Daemon from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::AI::Capability::Broker::Daemon
  source: pwn/ai/capability/broker/daemon.rb
---

# PWN::AI::Capability::Broker::Daemon

Linux-only, bounded network capability service. Never acquires privileges.

## When to use

Call `PWN::AI::Capability::Broker::Daemon` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/ai/capability/broker/daemon.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::AI::Capability::Broker::Daemon.help
PWN::AI::Capability::Broker::Daemon.dispatch(opts)
```

## Public methods

- `dispatch`
- `serve_client`
- `run`
- `main`
- `authors`
- `help`

## Source

`pwn/ai/capability/broker/daemon.rb`

## Verification

`PWN::AI::Capability::Broker::Daemon.respond_to?(:dispatch)` after the
module is loaded. Read the source for parameter names.
