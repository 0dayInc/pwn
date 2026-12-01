---
name: pwn-re-assembly
description: Drive PWN::RE::Assembly from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::RE::Assembly
  source: pwn/re/assembly.rb
---

# PWN::RE::Assembly

This plugin provides methods for converting between hex escaped opcodes and assembly instructions using the Metasm library.

## When to use

Call `PWN::RE::Assembly` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/re/assembly.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::RE::Assembly.help
PWN::RE::Assembly.opcodes_to_asm(opts)
```

## Public methods

- `opcodes_to_asm`
- `asm_to_opcodes`
- `assemble`
- `disassemble`
- `list_supported_archs`
- `authors`
- `help`

## Source

`pwn/re/assembly.rb`

## Verification

`PWN::RE::Assembly.respond_to?(:opcodes_to_asm)` after the
module is loaded. Read the source for parameter names.
