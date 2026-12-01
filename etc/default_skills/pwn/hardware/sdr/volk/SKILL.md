---
name: pwn-hardware-sdr-volk
description: Drive PWN::Hardware::SDR::Volk from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Hardware::SDR::Volk
  source: pwn/hardware/sdr/volk.rb
---

# PWN::Hardware::SDR::Volk

Thin VOLK (Vector-Optimized Library of Kernels) binding. Dispatches to SIMD kernels (SSE/AVX/NEON/…) when the host provides them. Used by PWN::Hardware::SDR::Decoder::DSP hot paths so MHz-rate I/Q work stays off the Ruby GC heap while orchestration remains pure Ruby. Nothing here shells out and nothing is compiled at gem-install time — if libvolk is missing, `.available?` is false and callers fall back.

## When to use

Call `PWN::Hardware::SDR::Volk` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/hardware/sdr/volk.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Hardware::SDR::Volk.help
PWN::Hardware::SDR::Volk.available?(opts)
```

## Public methods

- `available?`
- `unpack_s16le`
- `accumulate`
- `magnitude_squared`
- `sqrt`
- `scale`
- `dot_prod`
- `authors`
- `help`
- `load_error`
- `volk_16i_s32f_convert_32f`
- `volk_16i_s32f_convert_32f=`
- `volk_32f_accumulator_s32f`
- `volk_32f_accumulator_s32f=`
- `volk_32f_s32f_multiply_32f`
- `volk_32f_s32f_multiply_32f=`
- `volk_32f_sqrt_32f`
- `volk_32f_sqrt_32f=`
- `volk_32f_x2_dot_prod_32f`
- `volk_32f_x2_dot_prod_32f=`
- `volk_32fc_magnitude_squared_32f`
- `volk_32fc_magnitude_squared_32f=`
- `volk_free`
- `volk_get_alignment`
- `volk_malloc`

## Source

`pwn/hardware/sdr/volk.rb`

## Verification

`PWN::Hardware::SDR::Volk.respond_to?(:available?)` after the
module is loaded. Read the source for parameter names.
