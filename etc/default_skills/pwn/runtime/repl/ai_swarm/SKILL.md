---
name: pwn-runtime-repl-aiswarm
description: Drive PWN::Runtime::REPL::AISwarm from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Runtime::REPL::AISwarm
  source: pwn/runtime/repl/ai_swarm.rb
---

# PWN::Runtime::REPL::AISwarm

Console-owned controller over the existing Swarm persona APIs.

## When to use

Call `PWN::Runtime::REPL::AISwarm` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/runtime/repl/ai_swarm.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Runtime::REPL::AISwarm.help
PWN::Runtime::REPL::AISwarm.help(opts)
```

## Public methods

- `authors`
- `help`

## Source

`pwn/runtime/repl/ai_swarm.rb`

## Verification

`PWN::Runtime::REPL::AISwarm.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
