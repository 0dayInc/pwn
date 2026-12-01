---
name: pwn-re-capstone
description: Drive PWN::RE::Capstone from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::RE::Capstone
  source: pwn/re/capstone.rb
---

# PWN::RE::Capstone

Thin libcapstone disassembler.

## When to use

Call `PWN::RE::Capstone` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/re/capstone.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::RE::Capstone.help
PWN::RE::Capstone.available?(opts)
```

## Public methods

- `available?`
- `disassemble`
- `authors`
- `help`
- `cs_close`
- `cs_disasm`
- `cs_free`
- `cs_open`
- `cs_version`
- `load_error`

## Source

`pwn/re/capstone.rb`

## Verification

`PWN::RE::Capstone.respond_to?(:available?)` after the
module is loaded. Read the source for parameter names.
