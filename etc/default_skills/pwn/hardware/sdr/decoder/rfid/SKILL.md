---
name: pwn-hardware-sdr-decoder-rfid
description: Drive PWN::Hardware::SDR::Decoder::RFID from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Hardware::SDR::Decoder::RFID
  source: pwn/hardware/sdr/decoder/rfid.rb
---

# PWN::Hardware::SDR::Decoder::RFID

Protocol frames via .decode; energy observations only via .detect.

## When to use

Call `PWN::Hardware::SDR::Decoder::RFID` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/hardware/sdr/decoder/rfid.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Hardware::SDR::Decoder::RFID.help
PWN::Hardware::SDR::Decoder::RFID.parse_frame(opts)
```

## Public methods

- `parse_frame`
- `decode`
- `detect`
- `parse_line`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/hardware/sdr/decoder/rfid.rb`

## Verification

`PWN::Hardware::SDR::Decoder::RFID.respond_to?(:parse_frame)` after the
module is loaded. Read the source for parameter names.
