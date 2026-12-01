---
name: pwn-auth
description: Drive PWN::Auth from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Auth
  source: pwn/auth.rb
---

# PWN::Auth

This file, using the autoload directive loads Auth modules into memory only when they're needed. For more information, see: http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html

## When to use

Call `PWN::Auth` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/auth.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Auth.help
PWN::Auth.help(opts)
```

## Public methods

- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/auth.rb`

## Verification

`PWN::Auth.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
