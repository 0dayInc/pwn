---
name: pwn-hardware-sdr-decoder-adsb
description: Drive PWN::Hardware::SDR::Decoder::ADSB from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Hardware::SDR::Decoder::ADSB
  source: pwn/hardware/sdr/decoder/adsb.rb
---

# PWN::Hardware::SDR::Decoder::ADSB

ADS-B 1090 MHz Mode-S long-frame decoder. The UAT band selector is retained for compatibility, but UAT demodulation is not implemented. Prefer PWN::FFI::{RTLSdr,AdalmPluto,HackRF} at exactly 2 Msps and run a pure-Ruby Mode-S preamble correlator + 112-bit PPM slicer over magnitude samples. Missing I/Q raises; use .detect for energy only. Offline SBS-1 CSV → .parse_line.

## When to use

Call `PWN::Hardware::SDR::Decoder::ADSB` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/hardware/sdr/decoder/adsb.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Hardware::SDR::Decoder::ADSB.help
PWN::Hardware::SDR::Decoder::ADSB.crc24(opts)
```

## Public methods

- `crc24`
- `crc_ok?`
- `decode_modes`
- `surface_position`
- `airborne_position`
- `ais_char`
- `modes_altitude`
- `detect`
- `decode`
- `parse_line`
- `authors`
- `help`

## Source

`pwn/hardware/sdr/decoder/adsb.rb`

## Verification

`PWN::Hardware::SDR::Decoder::ADSB.respond_to?(:crc24)` after the
module is loaded. Read the source for parameter names.
