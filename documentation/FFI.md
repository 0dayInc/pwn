# `PWN::FFI` - Native Calls for DSP & RF Front-Ends

Thin `ffi`-gem bindings to **already-installed** system shared objects. The binding wrappers do not compile at `gem install` time or shell out.
Optional bundled DSP acceleration requires a separate explicit build. If a `.so` is missing the
module still loads and `.available?` returns `false` so callers fall back to
pure Ruby.

`PWN::FFI` is the dispatcher, not the binding home. `lib/pwn/ffi.rb` keeps
`PubFFI = ::FFI` and a `HOMES` map. `available?(mod: :Liquid)` resolves
`PWN::Hardware::SDR::Liquid`. `backends` reports every home except `Stdio`.
There is no `lib/pwn/ffi/` directory.

```ruby
PWN::FFI.backends
# => {AdalmPluto: true, Capstone: false, DSPNative: false, FFTW: true,
#     HackRF: true, Keystone: false, Liquid: true, RTLSdr: true,
#     SoapySDR: true, Volk: true}

PWN::FFI.available?(mod: :Volk)  # => true/false
```

The booleans above are illustrative. A missing shared object loads and
returns `false`; it does not mean that backend is installed on every host.

## Install the shared objects

```bash
pwn setup --profile sdr   # rtl-sdr, hackrf, libiio/libad9361, SoapySDR,
                          # libvolk, libliquid, libfftw3, libsndfile, libusb
```

`pwn setup` (the [doctor](Installation.md)) reports each `PWN::FFI` backend
as `ok` / `MISSING` and knows the correct package name on `apt` / `dnf` /
`pacman` / `brew` / `port`.

## Where the bindings live

| Call `PWN::FFI.available?(mod:)` | Module | Shared object | Role |
|---|---|---|---|
| `:Volk` | `PWN::Hardware::SDR::Volk` | `libvolk` | SIMD kernels: s16 to f32 convert, accumulate, \|z\|^2, scale, dot-product. Backs `Decoder::DSP.unpack_s16le` / `rms_dbfs`. |
| `:Liquid` | `PWN::Hardware::SDR::Liquid` | `libliquid` | liquid-dsp: `freqdem` (FM demod), `msresamp_rrrf` (arbitrary resample), Kaiser FIR, DC blocker. Backs `Decoder::DSP.resample` / `dc_block`. |
| `:FFTW` | `PWN::Hardware::SDR::FFTW` | `libfftw3f` | Single-precision FFTW3: real and complex 1-D FFTs, magnitude / power-dB helpers. |
| `:RTLSdr` | `PWN::Hardware::SDR::RTLSdr` | `librtlsdr` | Device list, open/tune/gain, blocking `read_sync` of raw cu8 I/Q. |
| `:HackRF` | `PWN::Hardware::SDR::HackRF` | `libhackrf` | Open/tune/rate/gains plus callback RX streaming of raw cs8 I/Q. |
| `:AdalmPluto` | `PWN::Hardware::SDR::AdalmPluto` | `libiio` (+ `libad9361`) | ADALM-Pluto. USB or `ip:192.168.2.1`. |
| `:SoapySDR` | `PWN::Hardware::SDR::SoapySDR` | `libSoapySDR` | Enumerate and stream cs16 I/Q from Soapy-backed front-ends. |
| `:DSPNative` | `PWN::Hardware::SDR::DSPNative` | bundled PWN DSP shared object | Optional packed DSP kernels; requires an explicit native build. |
| `:Capstone` | `PWN::RE::Capstone` | `libcapstone` | Optional disassembly. |
| `:Keystone` | `PWN::RE::Keystone` | `libkeystone` | Optional assembly. |
| `:Stdio` | `PWN::Runtime::Stdio` | `libc` | `puts` / `printf` / `scanf` for shellcode and format-string research. Omitted from `backends`. |

## Design rules

1. **Thin & optional.** Attach a minimal surface; prefer high-level Ruby wrappers
   (`Liquid.freq_demod`, `Volk.unpack_s16le`) over raw C pointers in call sites.
2. **No install-time compile.** Use the system package (`libvolk-dev`,
   `libliquid-dev`, `libfftw3-dev`, `libhackrf-dev`, `libiio-dev`, ...). Install
   them all with **`pwn setup --profile sdr`** (see [Installation](Installation.md)).
   Missing numerical backends can use supported Ruby fallbacks; missing
   radio libraries cannot manufacture hardware I/O or protocol support.
3. **Namespace hygiene.** `PubFFI = ::FFI` (defined once in `lib/pwn/ffi.rb`)
   avoids the `PWN::FFI` vs `::FFI` collision when modules `extend PubFFI::Library`.
4. **Uniform front-end contract.** Every hardware binding exposes the same
   verbs: `available?`, `open`, `configure`, `start_rx`, `read_sync`, `stop_rx`,
   `close`, plus a one-shot `capture` where practical. `Decoder::Base.run_iq`
   only depends on that contract, not on any specific radio.
5. **Fallbacks in DSP.** `PWN::Hardware::SDR::Decoder::DSP` probes `PWN::FFI.available?`
   and rescues into pure Ruby. Toggle globally with
   `PWN::Hardware::SDR::Decoder::DSP.native = false`.

## REPL examples

```ruby
# SIMD-unpack GQRX audio
raw = udp_chunk  # s16le bytes
samples = PWN::Hardware::SDR::Volk.unpack_s16le(data: raw)

# FM demod of complex baseband
audio = PWN::Hardware::SDR::Liquid.freq_demod(iq: interleaved_iq, kf: 0.5)

# Real FFT power spectrum
db = PWN::Hardware::SDR::FFTW.rfft_power_db(samples: audio, n: 4096)

# RF front-end inventory
PWN::Hardware::SDR::SoapySDR.list_devices
PWN::Hardware::SDR::HackRF.info
PWN::Hardware::SDR::RTLSdr.list_devices
PWN::Hardware::SDR::AdalmPluto.list_uris

# Stream raw I/Q from ANY Soapy-backed device
h = PWN::Hardware::SDR::SoapySDR.open(args: 'driver=rtlsdr')
PWN::Hardware::SDR::SoapySDR.configure(handle: h, freq_hz: 929_612_500, rate_hz: 2_048_000)
PWN::Hardware::SDR::SoapySDR.start_rx(handle: h)
data = PWN::Hardware::SDR::SoapySDR.read_sync(handle: h)   # cs16le interleaved I/Q
PWN::Hardware::SDR::SoapySDR.close(handle: h)

# One-shot HackRF capture
iq = PWN::Hardware::SDR::HackRF.capture(freq_hz: 1_090_000_000, rate_hz: 2_000_000, samples: 262_144)
```

## Decoder integration boundaries

Shared Base/DSP code can use these bindings for integer IQ streams and numerical
acceleration. Available bindings are not proof of a connected radio, supported
protocol mode, sufficient sample rate or realtime throughput. A detector output
is not a decoded payload. Protocol entry points and required native processes
are documented in [SDR Decoder Coverage](SDR-Decoder-Coverage.md).

Some protocol modes invoke native executables (for example `rtl_433`, `proxmark3`,
`gnss-sdr`, `redsea` and the LTE bridge); “no decoder shells out” is not a current
contract. Keep offline fixture, native-backend and live RF evidence separate.

**See also:** [SDR](SDR.md) - [Hardware](Hardware.md)

[<- Home](Home.md)
