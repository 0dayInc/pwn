---
name: pwn-re-rop
description: Drive PWN::RE::ROP from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::RE::ROP
  source: pwn/re/rop.rb
---

# PWN::RE::ROP

Read-only gadget enumeration; clobbers are conservative syntactic estimates.

## When to use

Call `PWN::RE::ROP` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/re/rop.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::RE::ROP.help
PWN::RE::ROP.required_bins(opts)
```

## Public methods

- `required_bins`
- `parse`
- `gadgets`
- `filter`
- `authors`
- `help`

## Source

`pwn/re/rop.rb`

## Verification

`PWN::RE::ROP.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
