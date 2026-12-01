---
name: pwn-sbom
description: Drive PWN::SBOM from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::SBOM
  source: pwn/sbom.rb
---

# PWN::SBOM

Supply-chain and image scanners.

## When to use

Call `PWN::SBOM` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/sbom.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::SBOM.help
PWN::SBOM.help(opts)
```

## Public methods

- `authors`
- `help`

## Source

`pwn/sbom.rb`

## Verification

`PWN::SBOM.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
