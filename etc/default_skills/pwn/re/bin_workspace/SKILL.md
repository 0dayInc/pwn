---
name: pwn-re-binworkspace
description: Drive PWN::RE::BinWorkspace from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::RE::BinWorkspace
  source: pwn/re/bin_workspace.rb
---

# PWN::RE::BinWorkspace

Persistent per-binary analysis workspace keyed by sha256.

## When to use

Call `PWN::RE::BinWorkspace` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/re/bin_workspace.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::RE::BinWorkspace.help
PWN::RE::BinWorkspace.for(opts)
```

## Public methods

- `for`
- `annotate`
- `notes`
- `authors`
- `help`

## Source

`pwn/re/bin_workspace.rb`

## Verification

`PWN::RE::BinWorkspace.respond_to?(:for)` after the
module is loaded. Read the source for parameter names.
