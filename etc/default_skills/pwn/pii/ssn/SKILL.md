---
name: pwn-pii-ssn
description: Drive PWN::PII::SSN from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::PII::SSN
  source: pwn/pii/ssn.rb
---

# PWN::PII::SSN

This plugin provides useful social security number capabilities

## When to use

Call `PWN::PII::SSN` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/pii/ssn.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::PII::SSN.help
PWN::PII::SSN.generate(opts)
```

## Public methods

- `generate`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/pii/ssn.rb`

## Verification

`PWN::PII::SSN.respond_to?(:generate)` after the
module is loaded. Read the source for parameter names.
