---
name: pwn-net
description: Drive PWN::Net from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Net
  source: pwn/net.rb
---

# PWN::Net

This file, using the autoload directive loads Net modules into memory only when they're needed. For more information, see: http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html

## When to use

Call `PWN::Net` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/net.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Net.help
PWN::Net.help(opts)
```

## Public methods

- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/net.rb`

## Verification

`PWN::Net.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
