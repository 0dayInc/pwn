---
name: pwn-recon-waybackmachine
description: Drive PWN::Recon::WaybackMachine from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Recon::WaybackMachine
  source: pwn/recon/wayback_machine.rb
---

# PWN::Recon::WaybackMachine

This plugin supports Wayback Machine actions.

## When to use

Call `PWN::Recon::WaybackMachine` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/recon/wayback_machine.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Recon::WaybackMachine.help
PWN::Recon::WaybackMachine.open(opts)
```

## Public methods

- `open`
- `search`
- `timetravel`
- `close`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/recon/wayback_machine.rb`

## Verification

`PWN::Recon::WaybackMachine.respond_to?(:open)` after the
module is loaded. Read the source for parameter names.
