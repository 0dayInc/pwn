---
name: pwn-re-frida
description: Drive PWN::RE::Frida from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::RE::Frida
  source: pwn/re/frida.rb
---

# PWN::RE::Frida

Frida attach/spawn + script injection.

## When to use

Call `PWN::RE::Frida` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/re/frida.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::RE::Frida.help
PWN::RE::Frida.required_bins(opts)
```

## Public methods

- `required_bins`
- `ps`
- `attach`
- `spawn`
- `ssl_pinning_script`
- `authors`
- `help`

## Source

`pwn/re/frida.rb`

## Verification

`PWN::RE::Frida.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
