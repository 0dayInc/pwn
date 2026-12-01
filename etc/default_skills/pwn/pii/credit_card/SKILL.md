---
name: pwn-pii-creditcard
description: Drive PWN::PII::CreditCard from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::PII::CreditCard
  source: pwn/pii/credit_card.rb
---

# PWN::PII::CreditCard

This plugin provides useful credit card capabilities

## When to use

Call `PWN::PII::CreditCard` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/pii/credit_card.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::PII::CreditCard.help
PWN::PII::CreditCard.list_types(opts)
```

## Public methods

- `list_types`
- `generate`
- `type`
- `authors`
- `help`

## Source

`pwn/pii/credit_card.rb`

## Verification

`PWN::PII::CreditCard.respond_to?(:list_types)` after the
module is loaded. Read the source for parameter names.
