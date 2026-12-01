---
name: pwn-runtime-driver
description: Drive PWN::Runtime::Driver from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Runtime::Driver
  source: pwn/runtime/driver.rb
---

# PWN::Runtime::Driver

Used to consume options passed into PWN drivers and load PWN::Config::Env

## When to use

Call `PWN::Runtime::Driver` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/runtime/driver.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Runtime::Driver.help
PWN::Runtime::Driver.help(opts)
```

## Public methods

- `authors`
- `help`

## Source

`pwn/runtime/driver.rb`

## Verification

`PWN::Runtime::Driver.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
