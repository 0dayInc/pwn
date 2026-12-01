---
name: pwn-doc-ocr
description: Drive PWN::Doc::OCR from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Doc::OCR
  source: pwn/doc/ocr.rb
---

# PWN::Doc::OCR

This plugin processes images into readable text

## When to use

Call `PWN::Doc::OCR` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/doc/ocr.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Doc::OCR.help
PWN::Doc::OCR.process(opts)
```

## Public methods

- `process`
- `authors`
- `help`

## Source

`pwn/doc/ocr.rb`

## Verification

`PWN::Doc::OCR.respond_to?(:process)` after the
module is loaded. Read the source for parameter names.
