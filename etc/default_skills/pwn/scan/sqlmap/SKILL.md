---
name: pwn-scan-sqlmap
description: Drive PWN::Scan::Sqlmap from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Scan::Sqlmap
  source: pwn/scan/sqlmap.rb
---

# PWN::Scan::Sqlmap

sqlmap wrapper to pair with SAST SQL detection.

## When to use

Call `PWN::Scan::Sqlmap` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/scan/sqlmap.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Scan::Sqlmap.help
PWN::Scan::Sqlmap.required_bins(opts)
```

## Public methods

- `required_bins`
- `run`
- `authors`
- `help`

## Source

`pwn/scan/sqlmap.rb`

## Verification

`PWN::Scan::Sqlmap.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
