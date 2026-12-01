---
name: pwn-hardware-sdr-decoder-rds
description: Drive PWN::Hardware::SDR::Decoder::RDS from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Hardware::SDR::Decoder::RDS
  source: pwn/hardware/sdr/decoder/rds.rb
---

# PWN::Hardware::SDR::Decoder::RDS

RDS Decoder Module for FM Radio Signals. Two entry points: .sample — non-interactive structured Hash (agents / cron / tools) .decode — realtime JSONL/callback stream with optional ENTER stop Both share the same GQRX RDS protocol path (U RDS, p RDS_PI / PS_NAME / RADIOTEXT). .sample is the canonical mid-layer API that Extrospection and any other automation should call.

## When to use

Call `PWN::Hardware::SDR::Decoder::RDS` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/hardware/sdr/decoder/rds.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Hardware::SDR::Decoder::RDS.help
PWN::Hardware::SDR::Decoder::RDS.sample(opts)
```

## Public methods

- `sample`
- `detect`
- `decode`
- `authors`
- `help`

## Source

`pwn/hardware/sdr/decoder/rds.rb`

## Verification

`PWN::Hardware::SDR::Decoder::RDS.respond_to?(:sample)` after the
module is loaded. Read the source for parameter names.
