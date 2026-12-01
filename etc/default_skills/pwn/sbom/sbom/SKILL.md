---
name: pwn-sbom-sbom
description: Drive PWN::SBOM::SBOM from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::SBOM::SBOM
  source: pwn/sbom/sbom.rb
---

# PWN::SBOM::SBOM

Generic lockfile/image CVE scan with engine selection.

## When to use

Call `PWN::SBOM::SBOM` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/sbom/sbom.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::SBOM::SBOM.help
PWN::SBOM::SBOM.required_bins(opts)
```

## Public methods

- `required_bins`
- `scan`
- `authors`
- `help`

## Source

`pwn/sbom/sbom.rb`

## Verification

`PWN::SBOM::SBOM.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
