---
name: pwn-re-ghidra
description: Drive PWN::RE::Ghidra from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::RE::Ghidra
  source: pwn/re/ghidra.rb
---

# PWN::RE::Ghidra

Headless Ghidra analyzeHeadless wrapper with r2 fallback.

## When to use

Call `PWN::RE::Ghidra` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/re/ghidra.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::RE::Ghidra.help
PWN::RE::Ghidra.required_bins(opts)
```

## Public methods

- `required_bins`
- `analyze`
- `decompile`
- `authors`
- `help`

## Source

`pwn/re/ghidra.rb`

## Verification

`PWN::RE::Ghidra.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
