---
name: pwn-reports-format
description: Drive PWN::Reports::Format from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Reports::Format
  source: pwn/reports/format.rb
---

# PWN::Reports::Format

Report serializers.

## When to use

Call `PWN::Reports::Format` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/reports/format.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Reports::Format.help
PWN::Reports::Format.help(opts)
```

## Public methods

- `authors`
- `help`

## Source

`pwn/reports/format.rb`

## Verification

`PWN::Reports::Format.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
