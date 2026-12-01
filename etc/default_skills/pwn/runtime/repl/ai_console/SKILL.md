---
name: pwn-runtime-repl-aiconsole
description: Drive PWN::Runtime::REPL::AIConsole from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Runtime::REPL::AIConsole
  source: pwn/runtime/repl/ai_console.rb
---

# PWN::Runtime::REPL::AIConsole

Single-owner fullscreen console: wrapped completion and private /vault edit; Ctrl+S saves encrypted, Esc cancels.

## When to use

Call `PWN::Runtime::REPL::AIConsole` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/runtime/repl/ai_console.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Runtime::REPL::AIConsole.help
PWN::Runtime::REPL::AIConsole.run(opts)
```

## Public methods

- `run`
- `theme`
- `authors`
- `help`

## Source

`pwn/runtime/repl/ai_console.rb`

## Verification

`PWN::Runtime::REPL::AIConsole.respond_to?(:run)` after the
module is loaded. Read the source for parameter names.
