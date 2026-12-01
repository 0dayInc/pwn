---
name: pwn-re-emulator
description: Drive PWN::RE::Emulator from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::RE::Emulator
  source: pwn/re/emulator.rb
---

# PWN::RE::Emulator

Unicorn-backed single-function emulation with a stub backend for tests.

## When to use

Call `PWN::RE::Emulator` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/re/emulator.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::RE::Emulator.help
PWN::RE::Emulator.emulate(opts)
```

## Public methods

- `emulate`
- `authors`
- `help`

## Source

`pwn/re/emulator.rb`

## Verification

`PWN::RE::Emulator.respond_to?(:emulate)` after the
module is loaded. Read the source for parameter names.
