---
name: pwn-runtime-repl-asm
description: Drive PWN::Runtime::REPL::ASM from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Runtime::REPL::ASM
  source: pwn/runtime/repl/asm.rb
---

# PWN::Runtime::REPL::ASM

pwn-asm REPL mode.

## When to use

Call `PWN::Runtime::REPL::ASM` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/runtime/repl/asm.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Runtime::REPL::ASM.help
PWN::Runtime::REPL::ASM.add_commands(opts)
```

## Public methods

- `add_commands`
- `authors`
- `theme`
- `help`

## Source

`pwn/runtime/repl/asm.rb`

## Verification

`PWN::Runtime::REPL::ASM.respond_to?(:add_commands)` after the
module is loaded. Read the source for parameter names.
