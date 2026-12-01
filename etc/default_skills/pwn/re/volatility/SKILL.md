---
name: pwn-re-volatility
description: Drive PWN::RE::Volatility from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::RE::Volatility
  source: pwn/re/volatility.rb
---

# PWN::RE::Volatility

volatility3 wrapper.

## When to use

Call `PWN::RE::Volatility` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/re/volatility.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::RE::Volatility.help
PWN::RE::Volatility.required_bins(opts)
```

## Public methods

- `required_bins`
- `run`
- `yara`
- `authors`
- `help`

## Source

`pwn/re/volatility.rb`

## Verification

`PWN::RE::Volatility.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
