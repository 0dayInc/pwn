---
name: pwn-runtime-repl-ai
description: Drive PWN::Runtime::REPL::AI from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Runtime::REPL::AI
  source: pwn/runtime/repl/ai.rb
---

# PWN::Runtime::REPL::AI

pwn-ai REPL mode.

## When to use

Call `PWN::Runtime::REPL::AI` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/runtime/repl/ai.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Runtime::REPL::AI.help
PWN::Runtime::REPL::AI.add_commands(opts)
```

## Public methods

- `add_commands`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/runtime/repl/ai.rb`

## Verification

`PWN::Runtime::REPL::AI.respond_to?(:add_commands)` after the
module is loaded. Read the source for parameter names.
