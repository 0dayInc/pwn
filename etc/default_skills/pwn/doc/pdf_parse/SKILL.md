---
name: pwn-doc-pdfparse
description: Drive PWN::Doc::PDFParse from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Doc::PDFParse
  source: pwn/doc/pdf_parse.rb
---

# PWN::Doc::PDFParse

This plugin is used for parsing and interacting with PDF files

## When to use

Call `PWN::Doc::PDFParse` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/doc/pdf_parse.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Doc::PDFParse.help
PWN::Doc::PDFParse.read_text(opts)
```

## Public methods

- `read_text`
- `authors`
- `help`

## Source

`pwn/doc/pdf_parse.rb`

## Verification

`PWN::Doc::PDFParse.respond_to?(:read_text)` after the
module is loaded. Read the source for parameter names.
