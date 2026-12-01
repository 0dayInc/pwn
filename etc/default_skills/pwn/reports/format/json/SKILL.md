---
name: pwn-reports-format-json
description: Drive PWN::Reports::Format::JSON from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Reports::Format::JSON
  source: pwn/reports/format/json.rb
---

# PWN::Reports::Format::JSON

Generic JSON report writer for pentest / findings payloads.

## When to use

Call `PWN::Reports::Format::JSON` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/reports/format/json.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Reports::Format::JSON.help
PWN::Reports::Format::JSON.generate(opts)
```

## Public methods

- `generate`
- `authors`
- `help`

## Source

`pwn/reports/format/json.rb`

## Verification

`PWN::Reports::Format::JSON.respond_to?(:generate)` after the
module is loaded. Read the source for parameter names.
