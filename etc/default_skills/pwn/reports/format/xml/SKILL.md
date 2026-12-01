---
name: pwn-reports-format-xml
description: Drive PWN::Reports::Format::XML from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Reports::Format::XML
  source: pwn/reports/format/xml.rb
---

# PWN::Reports::Format::XML

Generic XML report writer for pentest / findings payloads.

## When to use

Call `PWN::Reports::Format::XML` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/reports/format/xml.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Reports::Format::XML.help
PWN::Reports::Format::XML.generate(opts)
```

## Public methods

- `generate`
- `authors`
- `help`

## Source

`pwn/reports/format/xml.rb`

## Verification

`PWN::Reports::Format::XML.respond_to?(:generate)` after the
module is loaded. Read the source for parameter names.
