---
name: pwn-hardware-sdr-fftw
description: Drive PWN::Hardware::SDR::FFTW from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Hardware::SDR::FFTW
  source: pwn/hardware/sdr/fftw.rb
---

# PWN::Hardware::SDR::FFTW

Thin single-precision FFTW3 binding (`libfftw3f`). Used by PWN::Hardware::SDR::* spectrum work (GQRX FFT snapshots, wideband energy detectors) when MHz-rate FFTs outgrow pure-Ruby DFT. Missing library degrades cleanly via `.available?` — callers keep pure-Ruby fallbacks. No compile step at gem install; no shells. Plans are built with FFTW_ESTIMATE so first-call latency stays acceptable for REPL use.

## When to use

Call `PWN::Hardware::SDR::FFTW` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/hardware/sdr/fftw.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Hardware::SDR::FFTW.help
PWN::Hardware::SDR::FFTW.available?(opts)
```

## Public methods

- `available?`
- `rfft`
- `rfft_magnitude`
- `rfft_power_db`
- `cfft`
- `authors`
- `help`
- `fftwf_cleanup`
- `fftwf_destroy_plan`
- `fftwf_execute`
- `fftwf_free`
- `fftwf_malloc`
- `fftwf_plan_dft_1d`
- `fftwf_plan_dft_c2r_1d`
- `fftwf_plan_dft_r2c_1d`
- `load_error`

## Source

`pwn/hardware/sdr/fftw.rb`

## Verification

`PWN::Hardware::SDR::FFTW.respond_to?(:available?)` after the
module is loaded. Read the source for parameter names.
