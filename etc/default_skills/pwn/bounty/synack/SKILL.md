---
name: pwn-bounty-synack
description: Drive PWN::Bounty::Synack from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Bounty::Synack
  source: pwn/bounty/synack.rb
---

# PWN::Bounty::Synack

This plugin supports platform.synack.com actions. YubiKey OATH MFA requires explicit confirm: true because HOTP advances counters and protected OATH accounts may require authentication; no automatic repair or deletion occurs.

## When to use

Call `PWN::Bounty::Synack` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/bounty/synack.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Bounty::Synack.help
PWN::Bounty::Synack.open(opts)
```

## Public methods

- `open`
- `login`
- `logout`
- `close`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/bounty/synack.rb`

## Verification

`PWN::Bounty::Synack.respond_to?(:open)` after the
module is loaded. Read the source for parameter names.
