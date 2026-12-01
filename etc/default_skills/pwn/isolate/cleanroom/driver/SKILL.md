---
name: pwncleanroomdriver
description: Drive PWNCleanroomDriver from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWNCleanroomDriver
  source: pwn/isolate/cleanroom/driver.rb
---

# PWNCleanroomDriver

Standalone stdlib controller; target execution occurs only in the worker.

## When to use

Call `PWNCleanroomDriver` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/isolate/cleanroom/driver.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWNCleanroomDriver.help
PWNCleanroomDriver.help(opts)
```

## Public methods

- `authors`
- `help`

## Source

`pwn/isolate/cleanroom/driver.rb`

## Verification

`PWNCleanroomDriver.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
