---
name: pwn-reports-format-markdown
description: Drive PWN::Reports::Format::Markdown from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Reports::Format::Markdown
  source: pwn/reports/format/markdown.rb
---

# PWN::Reports::Format::Markdown

Generic Markdown report writer for pentest / findings payloads.

## When to use

Call `PWN::Reports::Format::Markdown` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/reports/format/markdown.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Reports::Format::Markdown.help
PWN::Reports::Format::Markdown.generate(opts)
```

## Public methods

- `generate`
- `authors`
- `help`

## Source

`pwn/reports/format/markdown.rb`

## Verification

`PWN::Reports::Format::Markdown.respond_to?(:generate)` after the
module is loaded. Read the source for parameter names.
