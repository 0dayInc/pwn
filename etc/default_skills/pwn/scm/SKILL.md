---
name: pwn-scm
description: Drive PWN::SCM from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::SCM
  source: pwn/scm.rb
---

# PWN::SCM

This file, using the autoload directive loads SCM modules into memory only when they're needed. For more information, see: http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html

## When to use

Call `PWN::SCM` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/scm.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::SCM.help
PWN::SCM.help(opts)
```

## Public methods

- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/scm.rb`

## Verification

`PWN::SCM.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
