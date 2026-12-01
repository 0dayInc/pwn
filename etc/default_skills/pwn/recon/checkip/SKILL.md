---
name: pwn-recon-checkip
description: Drive PWN::Recon::Checkip from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Recon::Checkip
  source: pwn/recon/checkip.rb
---

# PWN::Recon::Checkip

This plugin supports Checkip actions.

## When to use

Call `PWN::Recon::Checkip` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/recon/checkip.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Recon::Checkip.help
PWN::Recon::Checkip.open(opts)
```

## Public methods

- `open`
- `close`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/recon/checkip.rb`

## Verification

`PWN::Recon::Checkip.respond_to?(:open)` after the
module is loaded. Read the source for parameter names.
