---
name: pwn-pii-ein
description: Drive PWN::PII::EIN from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::PII::EIN
  source: pwn/pii/ein.rb
---

# PWN::PII::EIN

This plugin provides useful employer identification number capabilities

## When to use

Call `PWN::PII::EIN` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/pii/ein.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::PII::EIN.help
PWN::PII::EIN.generate(opts)
```

## Public methods

- `generate`
- `authors`
- `help`

## Source

`pwn/pii/ein.rb`

## Verification

`PWN::PII::EIN.respond_to?(:generate)` after the
module is loaded. Read the source for parameter names.
