---
name: pwn-recon-torch
description: Drive PWN::Recon::Torch from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Recon::Torch
  source: pwn/recon/torch.rb
---

# PWN::Recon::Torch

This plugin supports Torch (Tor Search Engine) actions.

## When to use

Call `PWN::Recon::Torch` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/recon/torch.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Recon::Torch.help
PWN::Recon::Torch.open(opts)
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

`pwn/recon/torch.rb`

## Verification

`PWN::Recon::Torch.respond_to?(:open)` after the
module is loaded. Read the source for parameter names.
