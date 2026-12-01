---
name: pwn-recon-duckduckgo
description: Drive PWN::Recon::Duckduckgo from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Recon::Duckduckgo
  source: pwn/recon/duckduckgo.rb
---

# PWN::Recon::Duckduckgo

This plugin supports Duckduckgo actions.

## When to use

Call `PWN::Recon::Duckduckgo` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/recon/duckduckgo.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Recon::Duckduckgo.help
PWN::Recon::Duckduckgo.open(opts)
```

## Public methods

- `open`
- `search`
- `onion`
- `close`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/recon/duckduckgo.rb`

## Verification

`PWN::Recon::Duckduckgo.respond_to?(:open)` after the
module is loaded. Read the source for parameter names.
