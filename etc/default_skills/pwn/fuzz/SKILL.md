---
name: pwn-fuzz
description: Drive PWN::Fuzz from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Fuzz
  source: pwn/fuzz.rb
---

# PWN::Fuzz

This file, using the autoload directive loads Fuzz modules into memory only when they're needed. For more information, see: http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html

## When to use

Call `PWN::Fuzz` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/fuzz.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Fuzz.help
PWN::Fuzz.help(opts)
```

## Public methods

- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/fuzz.rb`

## Verification

`PWN::Fuzz.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
