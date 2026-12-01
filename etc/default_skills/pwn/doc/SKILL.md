---
name: pwn-doc
description: Drive PWN::Doc from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Doc
  source: pwn/doc.rb
---

# PWN::Doc

This file, using the autoload directive loads Doc modules into memory only when they're needed. For more information, see: http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html

## When to use

Call `PWN::Doc` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/doc.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Doc.help
PWN::Doc.help(opts)
```

## Public methods

- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/doc.rb`

## Verification

`PWN::Doc.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
