---
name: pwn-bounty-bugcrowd
description: Drive PWN::Bounty::BugCrowd from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Bounty::BugCrowd
  source: pwn/bounty/bug_crowd.rb
---

# PWN::Bounty::BugCrowd

This plugin supports bugcrowd.com actions. YubiKey OATH MFA requires explicit confirm: true because HOTP advances counters and protected OATH accounts may require authentication; no automatic repair or deletion occurs.

## When to use

Call `PWN::Bounty::BugCrowd` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/bounty/bug_crowd.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Bounty::BugCrowd.help
PWN::Bounty::BugCrowd.open(opts)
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

`pwn/bounty/bug_crowd.rb`

## Verification

`PWN::Bounty::BugCrowd.respond_to?(:open)` after the
module is loaded. Read the source for parameter names.
