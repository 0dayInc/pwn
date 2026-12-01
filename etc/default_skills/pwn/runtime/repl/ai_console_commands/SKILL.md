---
name: pwn-runtime-repl-aiconsolecommands
description: Drive PWN::Runtime::REPL::AIConsoleCommands from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Runtime::REPL::AIConsoleCommands
  source: pwn/runtime/repl/ai_console_commands.rb
---

# PWN::Runtime::REPL::AIConsoleCommands

Live slash-command parameter completion. Never calls a provider.

## When to use

Call `PWN::Runtime::REPL::AIConsoleCommands` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/runtime/repl/ai_console_commands.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Runtime::REPL::AIConsoleCommands.help
PWN::Runtime::REPL::AIConsoleCommands.complete(opts)
```

## Public methods

- `complete`
- `authors`
- `help`

## Source

`pwn/runtime/repl/ai_console_commands.rb`

## Verification

`PWN::Runtime::REPL::AIConsoleCommands.respond_to?(:complete)` after the
module is loaded. Read the source for parameter names.
