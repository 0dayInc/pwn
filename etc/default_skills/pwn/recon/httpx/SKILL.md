---
name: pwn-recon-httpx
description: Drive PWN::Recon::Httpx from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Recon::Httpx
  source: pwn/recon/httpx.rb
---

# PWN::Recon::Httpx

httpx JSONL probe: live URLs, status, title, and detected tech stack.

## When to use

Call `PWN::Recon::Httpx` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/recon/httpx.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Recon::Httpx.help
PWN::Recon::Httpx.required_bins(opts)
```

## Public methods

- `required_bins`
- `probe`
- `techs`
- `authors`
- `help`

## Source

`pwn/recon/httpx.rb`

## Verification

`PWN::Recon::Httpx.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
