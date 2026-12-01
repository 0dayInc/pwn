# Hardware & Physical-Layer Hacking

![Hardware hacking](diagrams/hardware-hacking.svg)
![Reverse engineering](diagrams/reverse-engineering-flow.svg)

> **Install:** `pwn setup --profile hardware` - libusb · adb · baresip
> (Serial · BusPirate · Android · BareSIP · `extro_serial` ·
> `extro_telecomm`). See [Installation](Installation.md).

## Serial / Bus

| Module | Use |
|---|---|
| `PWN::Hardware::Serial` | Generic UART (`/dev/ttyUSB*`) - read/write, baud detect |
| `PWN::Hardware::BusPirate` | SPI/I²C/1-Wire via Bus Pirate |
| `PWN::Hardware::MSR206` | ISO magstripe read/write (tracks 1-3) |

CLI: `pwn_serial_msr206`, `pwn_serial_qualcomm_commands`,
`pwn_serial_check_voicemail`, `pwn_serial_son_micro_sm132_rfid`

## Mobile

`PWN::Hardware::Android` - `adb_net_connect`, `adb_sh`, `adb_push/pull`,
`take_screenshot`, `screen_record`, `list_installed_apps`, `dumpsys`,
`open_app`, `find_hidden_codes`, `swipe`, `input`, `input_special`,
`invoke_event_listener`. CLI war-dialer: `pwn_android_war_dialer`.

## Voice / Telephony

`PWN::Comms::BareSIP` (SIP recon/war-dial), `PWN::Comms::Voice` (TTS).
CLI: `pwn_phone`.

## Radio

See [SDR](SDR.md) - GQRX, FlipperZero, RFIDler, SonMicro.

## Binary / RE

- `PWN::RE::XXD` - hex dump / patch
- `PWN::RE::Assembly` + `pwn-asm` REPL - opcodes ↔ asm, multi-arch
- `PWN::SBOM::BlackDuckBinaryAnalysis` - SBOM + CVE match on firmware
- [`PWN::FFI`](FFI.md) - call libc from Ruby

[← Home](Home.md) · [SDR](SDR.md) · [FFI](FFI.md)
