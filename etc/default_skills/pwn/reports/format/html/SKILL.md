---
name: pwn-reports-format-html
description: Drive PWN::Reports::Format::HTML from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Reports::Format::HTML
  source: pwn/reports/format/html.rb
---

# PWN::Reports::Format::HTML

Generic HTML report writer for pentest / findings payloads.

## When to use

Call `PWN::Reports::Format::HTML` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/reports/format/html.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Reports::Format::HTML.help
PWN::Reports::Format::HTML.generate(opts)
```

## Public methods

- `generate`
- `authors`
- `help`

## Source

`pwn/reports/format/html.rb`

## Verification

`PWN::Reports::Format::HTML.respond_to?(:generate)` after the
module is loaded. Read the source for parameter names.
