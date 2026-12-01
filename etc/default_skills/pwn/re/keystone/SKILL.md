---
name: pwn-re-keystone
description: Drive PWN::RE::Keystone from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::RE::Keystone
  source: pwn/re/keystone.rb
---

# PWN::RE::Keystone

Thin libkeystone assembler.

## When to use

Call `PWN::RE::Keystone` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/re/keystone.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::RE::Keystone.help
PWN::RE::Keystone.available?(opts)
```

## Public methods

- `available?`
- `assemble`
- `authors`
- `help`
- `load_error`

## Source

`pwn/re/keystone.rb`

## Verification

`PWN::RE::Keystone.respond_to?(:available?)` after the
module is loaded. Read the source for parameter names.
