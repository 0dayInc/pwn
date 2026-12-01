---
name: pwn-re-redb
description: Drive PWN::RE::REDB from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::RE::REDB
  source: pwn/re/redb.rb
---

# PWN::RE::REDB

Persistent per-binary analysis DB under ~/.pwn/redb.

## When to use

Call `PWN::RE::REDB` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/re/redb.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::RE::REDB.help
PWN::RE::REDB.open(opts)
```

## Public methods

- `open`
- `funcs`
- `xrefs_to`
- `strings`
- `decompile`
- `annotate`
- `authors`
- `help`

## Source

`pwn/re/redb.rb`

## Verification

`PWN::RE::REDB.respond_to?(:open)` after the
module is loaded. Read the source for parameter names.
