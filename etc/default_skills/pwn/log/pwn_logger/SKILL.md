---
name: pwn-log-pwnlogger
description: Drive PWN::Log::PWNLogger from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Log::PWNLogger
  source: pwn/log/pwn_logger.rb
---

# PWN::Log::PWNLogger

This plugin is used to instantiate a PWN logger with a custom message format

## When to use

Call `PWN::Log::PWNLogger` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/log/pwn_logger.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Log::PWNLogger.help
PWN::Log::PWNLogger.create(opts)
```

## Public methods

- `create`
- `authors`
- `help`

## Source

`pwn/log/pwn_logger.rb`

## Verification

`PWN::Log::PWNLogger.respond_to?(:create)` after the
module is loaded. Read the source for parameter names.
