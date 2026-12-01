---
name: pwn-doc-scannablecodes
description: Drive PWN::Doc::ScannableCodes from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Doc::ScannableCodes
  source: pwn/doc/scannable_codes.rb
---

# PWN::Doc::ScannableCodes

This plugin is used to Create Scannable BarCodes and QR Codes

## When to use

Call `PWN::Doc::ScannableCodes` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/doc/scannable_codes.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Doc::ScannableCodes.help
PWN::Doc::ScannableCodes.generate(opts)
```

## Public methods

- `generate`
- `authors`
- `help`

## Source

`pwn/doc/scannable_codes.rb`

## Verification

`PWN::Doc::ScannableCodes.respond_to?(:generate)` after the
module is loaded. Read the source for parameter names.
