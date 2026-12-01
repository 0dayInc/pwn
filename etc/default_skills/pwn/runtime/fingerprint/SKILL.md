---
name: pwn-runtime-fingerprint
description: Drive PWN::Runtime::Fingerprint from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Runtime::Fingerprint
  source: pwn/runtime/fingerprint.rb
---

# PWN::Runtime::Fingerprint

Read-only deployment diagnostics. A disk observation at compilation is not an attestation of VM bytecode, native extensions, or later monkey patches.

## When to use

Call `PWN::Runtime::Fingerprint` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/runtime/fingerprint.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Runtime::Fingerprint.help
PWN::Runtime::Fingerprint.report(opts)
```

## Public methods

- `report`
- `authors`
- `help`

## Source

`pwn/runtime/fingerprint.rb`

## Verification

`PWN::Runtime::Fingerprint.respond_to?(:report)` after the
module is loaded. Read the source for parameter names.
