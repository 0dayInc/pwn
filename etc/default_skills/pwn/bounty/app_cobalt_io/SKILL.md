---
name: pwn-bounty-appcobaltio
description: Drive PWN::Bounty::AppCobaltIO from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Bounty::AppCobaltIO
  source: pwn/bounty/app_cobalt_io.rb
---

# PWN::Bounty::AppCobaltIO

This plugin supports app.cobalt.io actions. YubiKey OATH MFA requires explicit confirm: true because HOTP advances counters and protected OATH accounts may require authentication; no automatic repair or deletion occurs.

## When to use

Call `PWN::Bounty::AppCobaltIO` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/bounty/app_cobalt_io.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Bounty::AppCobaltIO.help
PWN::Bounty::AppCobaltIO.open(opts)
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

`pwn/bounty/app_cobalt_io.rb`

## Verification

`PWN::Bounty::AppCobaltIO.respond_to?(:open)` after the
module is loaded. Read the source for parameter names.
