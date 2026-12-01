---
name: pwn-hardware-sdr-rfidler
description: Drive PWN::Hardware::SDR::RFIDler from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Hardware::SDR::RFIDler
  source: pwn/hardware/sdr/rfidler.rb
---

# PWN::Hardware::SDR::RFIDler

This plugin is used for interacting with an RFIDler using the the screen command as a terminal emulator.

## When to use

Call `PWN::Hardware::SDR::RFIDler` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/hardware/sdr/rfidler.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Hardware::SDR::RFIDler.help
PWN::Hardware::SDR::RFIDler.connect_via_screen(opts)
```

## Public methods

- `connect_via_screen`
- `authors`
- `help`

## Source

`pwn/hardware/sdr/rfidler.rb`

## Verification

`PWN::Hardware::SDR::RFIDler.respond_to?(:connect_via_screen)` after the
module is loaded. Read the source for parameter names.
