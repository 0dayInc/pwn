---
name: pwn-recon-bing
description: Drive PWN::Recon::Bing from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Recon::Bing
  source: pwn/recon/bing.rb
---

# PWN::Recon::Bing

This plugin supports Bing actions.

## When to use

Call `PWN::Recon::Bing` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/recon/bing.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Recon::Bing.help
PWN::Recon::Bing.open(opts)
```

## Public methods

- `open`
- `search`
- `close`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/recon/bing.rb`

## Verification

`PWN::Recon::Bing.respond_to?(:open)` after the
module is loaded. Read the source for parameter names.
