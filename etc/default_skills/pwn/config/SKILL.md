---
name: pwn-config
description: Drive PWN::Config from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Config
  source: pwn/config.rb
---

# PWN::Config

Operator configuration, recovery copies, and the loaded settings.

## When to use

Call `PWN::Config` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/config.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Config.help
PWN::Config.help(opts)
```

## Public methods

- `authors`
- `help`

## Source

`pwn/config.rb`

## Verification

`PWN::Config.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
