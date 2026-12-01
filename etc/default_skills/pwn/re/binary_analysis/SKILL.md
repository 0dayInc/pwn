---
name: pwn-re-binaryanalysis
description: Drive PWN::RE::BinaryAnalysis from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::RE::BinaryAnalysis
  source: pwn/re/binary_analysis.rb
---

# PWN::RE::BinaryAnalysis

Bounded, argv-only read-only backend shared by normalized analysis adapters.

## When to use

Call `PWN::RE::BinaryAnalysis` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/re/binary_analysis.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::RE::BinaryAnalysis.help
PWN::RE::BinaryAnalysis.available?(opts)
```

## Public methods

- `available?`
- `run`
- `analyze`
- `authors`
- `help`

## Source

`pwn/re/binary_analysis.rb`

## Verification

`PWN::RE::BinaryAnalysis.respond_to?(:available?)` after the
module is loaded. Read the source for parameter names.
