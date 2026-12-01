---
name: pwn-hardware-android
description: Drive PWN::Hardware::Android from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Hardware::Android
  source: pwn/hardware/android.rb
---

# PWN::Hardware::Android

PWN module used to interact w/ Android Devices

## When to use

Call `PWN::Hardware::Android` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/hardware/android.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Hardware::Android.help
PWN::Hardware::Android.adb_net_connect(opts)
```

## Public methods

- `adb_net_connect`
- `adb_sh`
- `adb_push`
- `adb_pull`
- `take_screenshot`
- `screen_record`
- `list_installed_apps`
- `dumpsys`
- `open_app`
- `find_hidden_codes`
- `swipe`
- `input`
- `input_special`
- `close_app`
- `invoke_event_listener`
- `adb_net_disconnect`
- `apk_pipeline`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/hardware/android.rb`

## Verification

`PWN::Hardware::Android.respond_to?(:adb_net_connect)` after the
module is loaded. Read the source for parameter names.
