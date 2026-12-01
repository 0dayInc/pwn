---
name: pwn-reports-format-pdf
description: Drive PWN::Reports::Format::PDF from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Reports::Format::PDF
  source: pwn/reports/format/pdf.rb
---

# PWN::Reports::Format::PDF

Generic PDF report writer for pentest / findings payloads. Emits a minimal PDF 1.4 document (no wkhtmltopdf).

## When to use

Call `PWN::Reports::Format::PDF` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/reports/format/pdf.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Reports::Format::PDF.help
PWN::Reports::Format::PDF.generate(opts)
```

## Public methods

- `generate`
- `authors`
- `help`

## Source

`pwn/reports/format/pdf.rb`

## Verification

`PWN::Reports::Format::PDF.respond_to?(:generate)` after the
module is loaded. Read the source for parameter names.
