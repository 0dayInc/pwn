---
name: pwn-re-binaryparser
description: Drive PWN::RE::BinaryParser from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::RE::BinaryParser
  source: pwn/re/binary_parser.rb
---

# PWN::RE::BinaryParser

ELF/PE/Mach-O headers, sections, symbols, imports/exports, relocations via Metasm loaders.

## When to use

Call `PWN::RE::BinaryParser` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/re/binary_parser.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::RE::BinaryParser.help
PWN::RE::BinaryParser.required_bins(opts)
```

## Public methods

- `required_bins`
- `load_exe`
- `info`
- `sections`
- `symbols`
- `imports`
- `exports`
- `relocations`
- `elf_resolve`
- `triage`
- `diff`
- `authors`
- `help`

## Source

`pwn/re/binary_parser.rb`

## Verification

`PWN::RE::BinaryParser.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
