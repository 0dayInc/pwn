---
name: pwn-reports-format-csv
description: Drive PWN::Reports::Format::CSV from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Reports::Format::CSV
  source: pwn/reports/format/csv.rb
---

# PWN::Reports::Format::CSV

Generic CSV report writer for pentest / findings payloads.

## When to use

Call `PWN::Reports::Format::CSV` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/reports/format/csv.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Reports::Format::CSV.help
PWN::Reports::Format::CSV.generate(opts)
```

## Public methods

- `generate`
- `authors`
- `help`

## Source

`pwn/reports/format/csv.rb`

## Verification

`PWN::Reports::Format::CSV.respond_to?(:generate)` after the
module is loaded. Read the source for parameter names.
