---
name: pwn-hardware-sdr-dspnative
description: Drive PWN::Hardware::SDR::DSPNative from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Hardware::SDR::DSPNative
  source: pwn/hardware/sdr/dsp_native.rb
---

# PWN::Hardware::SDR::DSPNative

Optional bundled double-precision packed IQ kernels. Explicit build only; no runtime compiler, search-path loading, or shared temporary cache.

## When to use

Call `PWN::Hardware::SDR::DSPNative` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/hardware/sdr/dsp_native.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Hardware::SDR::DSPNative.help
PWN::Hardware::SDR::DSPNative.available?(opts)
```

## Public methods

- `available?`
- `process_iq`
- `cfft_mag`
- `authors`
- `help`
- `load_error`

## Source

`pwn/hardware/sdr/dsp_native.rb`

## Verification

`PWN::Hardware::SDR::DSPNative.respond_to?(:available?)` after the
module is loaded. Read the source for parameter names.
