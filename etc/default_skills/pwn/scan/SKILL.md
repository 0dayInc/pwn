---
name: pwn-scan
description: Drive PWN::Scan from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Scan
  source: pwn/scan.rb
---

# PWN::Scan

This file, using the autoload directive loads Scan modules into memory only when they're needed. For more information, see: http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html

## When to use

Call `PWN::Scan` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/scan.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Scan.help
PWN::Scan.help(opts)
```

## Public methods

- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/scan.rb`

## Verification

`PWN::Scan.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
