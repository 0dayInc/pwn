---
name: pwn-reports-format-sarif
description: Drive PWN::Reports::Format::SARIF from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Reports::Format::SARIF
  source: pwn/reports/format/sarif.rb
---

# PWN::Reports::Format::SARIF

SARIF 2.1.0 writer for finding export.

## When to use

Call `PWN::Reports::Format::SARIF` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/reports/format/sarif.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Reports::Format::SARIF.help
PWN::Reports::Format::SARIF.generate(opts)
```

## Public methods

- `generate`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/reports/format/sarif.rb`

## Verification

`PWN::Reports::Format::SARIF.respond_to?(:generate)` after the
module is loaded. Read the source for parameter names.
