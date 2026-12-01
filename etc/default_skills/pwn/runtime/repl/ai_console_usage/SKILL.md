---
name: pwn-runtime-repl-aiconsoleusage
description: Drive PWN::Runtime::REPL::AIConsoleUsage from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Runtime::REPL::AIConsoleUsage
  source: pwn/runtime/repl/ai_console_usage.rb
---

# PWN::Runtime::REPL::AIConsoleUsage

Provider-reported token totals. USD comes from the active model's published prices, then from explicitly configured rates. Missing prices stay unavailable.

## When to use

Call `PWN::Runtime::REPL::AIConsoleUsage` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/runtime/repl/ai_console_usage.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Runtime::REPL::AIConsoleUsage.help
PWN::Runtime::REPL::AIConsoleUsage.normalize(opts)
```

## Public methods

- `normalize`
- `estimate`
- `authors`
- `help`

## Source

`pwn/runtime/repl/ai_console_usage.rb`

## Verification

`PWN::Runtime::REPL::AIConsoleUsage.respond_to?(:normalize)` after the
module is loaded. Read the source for parameter names.
