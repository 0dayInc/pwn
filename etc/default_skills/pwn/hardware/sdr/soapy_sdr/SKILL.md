---
name: pwn-hardware-sdr-soapysdr
description: Drive PWN::Hardware::SDR::SoapySDR from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Hardware::SDR::SoapySDR
  source: pwn/hardware/sdr/soapy_sdr.rb
---

# PWN::Hardware::SDR::SoapySDR

Thin SoapySDR C-API binding (libSoapySDR). Inventory-focused first — enumerate devices and report API version so Extrospection `probe_rf` can list every Soapy-backed front-end (RTL-SDR, HackRF, Airspy, Pluto, UHD, …) without shelling out to `SoapySDRUtil`. Streaming: open/configure/start_rx/read_sync/stop_rx/close for CS16 I/Q so PWN::Hardware::SDR::Decoder::Base.run_iq can true-air decode from ANY Soapy-backed front-end. Missing lib -> .available? false, callers fall back to pure Ruby / other PWN::FFI front-ends.

## When to use

Call `PWN::Hardware::SDR::SoapySDR` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/hardware/sdr/soapy_sdr.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Hardware::SDR::SoapySDR.help
PWN::Hardware::SDR::SoapySDR.available?(opts)
```

## Public methods

- `available?`
- `info`
- `list_devices`
- `make`
- `unmake`
- `device_keys`
- `open`
- `configure`
- `start_rx`
- `read_sync`
- `stop_rx`
- `close`
- `authors`
- `help`
- `SoapySDRDevice_activateStream`
- `SoapySDRDevice_closeStream`
- `SoapySDRDevice_deactivateStream`
- `SoapySDRDevice_enumerate`
- `SoapySDRDevice_getDriverKey`
- `SoapySDRDevice_getHardwareKey`
- `SoapySDRDevice_getStreamMTU`
- `SoapySDRDevice_lastError`
- `SoapySDRDevice_make`
- `SoapySDRDevice_makeStrArgs`
- `SoapySDRDevice_readStream`
- `SoapySDRDevice_setBandwidth`
- `SoapySDRDevice_setFrequency`
- `SoapySDRDevice_setGain`
- `SoapySDRDevice_setGainMode`
- `SoapySDRDevice_setSampleRate`
- `SoapySDRDevice_setupStream`
- `SoapySDRDevice_unmake`
- `SoapySDRKwargsList_clear`
- `SoapySDR_getABIVersion`
- `SoapySDR_getAPIVersion`
- `SoapySDR_getLibVersion`
- `load_error`

## Source

`pwn/hardware/sdr/soapy_sdr.rb`

## Verification

`PWN::Hardware::SDR::SoapySDR.respond_to?(:available?)` after the
module is loaded. Read the source for parameter names.
