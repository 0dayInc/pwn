---
name: pwn-re-gdb
description: Drive PWN::RE::GDB from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::RE::GDB
  source: pwn/re/gdb.rb
---

# PWN::RE::GDB

gdb/MI batch driver: run-to-crash, registers, mitigations, core dumps.

## When to use

Call `PWN::RE::GDB` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/re/gdb.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::RE::GDB.help
PWN::RE::GDB.required_bins(opts)
```

## Public methods

- `required_bins`
- `batch`
- `run_to_crash`
- `registers`
- `mitigations`
- `core`
- `breakpoints`
- `crash_info`
- `debug_session`
- `ptrace_preflight`
- `authors`
- `help`

## Source

`pwn/re/gdb.rb`

## Verification

`PWN::RE::GDB.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
