---
name: pwn-runtime-ps
description: Drive PWN::Runtime::PS from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Runtime::PS
  source: pwn/runtime/ps.rb
---

# PWN::Runtime::PS

This plugin is a simple wrapper around the ps command.

## When to use

Call `PWN::Runtime::PS` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/runtime/ps.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Runtime::PS.help
PWN::Runtime::PS.list(opts)
```

## Public methods

- `list`
- `cleanup_pids`
- `authors`
- `help`

## Source

`pwn/runtime/ps.rb`

## Verification

`PWN::Runtime::PS.respond_to?(:list)` after the
module is loaded. Read the source for parameter names.
