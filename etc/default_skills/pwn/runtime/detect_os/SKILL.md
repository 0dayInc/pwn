---
name: pwn-runtime-detectos
description: Drive PWN::Runtime::DetectOS from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Runtime::DetectOS
  source: pwn/runtime/detect_os.rb
---

# PWN::Runtime::DetectOS

Detect host OS family, distro flavor, and version string.

## When to use

Call `PWN::Runtime::DetectOS` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/runtime/detect_os.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Runtime::DetectOS.help
PWN::Runtime::DetectOS.type(opts)
```

## Public methods

- `type`
- `arch`
- `endian`
- `distro`
- `version`
- `living_off_the_land`
- `authors`
- `help`

## Source

`pwn/runtime/detect_os.rb`

## Verification

`PWN::Runtime::DetectOS.respond_to?(:type)` after the
module is loaded. Read the source for parameter names.
