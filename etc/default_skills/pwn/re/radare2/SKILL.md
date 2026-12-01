---
name: pwn-re-radare2
description: Drive PWN::RE::Radare2 from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::RE::Radare2
  source: pwn/re/radare2.rb
---

# PWN::RE::Radare2

Persistent r2pipe-style session: open/cmd/cmdj/close plus helpers.

## When to use

Call `PWN::RE::Radare2` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/re/radare2.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::RE::Radare2.help
PWN::RE::Radare2.required_bins(opts)
```

## Public methods

- `required_bins`
- `open`
- `analyze`
- `cmd`
- `cmdj`
- `close`
- `functions`
- `xrefs_to`
- `xrefs_from`
- `disasm`
- `seek`
- `patch_bytes`
- `strings`
- `imports`
- `sections`
- `binary_info`
- `decompile`
- `analyze_all`
- `list_functions`
- `disasm_function`
- `xrefs`
- `authors`
- `help`

## Source

`pwn/re/radare2.rb`

## Verification

`PWN::RE::Radare2.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
