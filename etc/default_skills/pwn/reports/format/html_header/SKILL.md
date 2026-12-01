---
name: pwn-reports-format-htmlheader
description: Drive PWN::Reports::Format::HTMLHeader from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Reports::Format::HTMLHeader
  source: pwn/reports/format/html_header.rb
---

# PWN::Reports::Format::HTMLHeader

This plugin generates the HTML header and includes external JS/CSS libraries for PWN reports.

## When to use

Call `PWN::Reports::Format::HTMLHeader` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/reports/format/html_header.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Reports::Format::HTMLHeader.help
PWN::Reports::Format::HTMLHeader.generate(opts)
```

## Public methods

- `generate`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/reports/format/html_header.rb`

## Verification

`PWN::Reports::Format::HTMLHeader.respond_to?(:generate)` after the
module is loaded. Read the source for parameter names.
