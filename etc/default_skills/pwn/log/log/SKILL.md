---
name: pwn-log-log
description: Drive PWN::Log::Log from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Log::Log
  source: pwn/log/log.rb
---

# PWN::Log::Log

This plugin is used to instantiate a PWN logger with a custom message format

## When to use

Call `PWN::Log::Log` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/log/log.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Log::Log.help
PWN::Log::Log.append(opts)
```

## Public methods

- `append`
- `debug_enabled?`
- `debug_log_path`
- `start_debug`
- `trace_enabled?`
- `debug_dir`
- `next_request_log!`
- `finish_request_log!`
- `stop_debug`
- `capture_stderr!`
- `spinner_frame?`
- `raw_stderr`
- `quiet_tui!`
- `loud_tui!`
- `progress`
- `note_interrupt!`
- `note_exception!`
- `mirror_tui!`
- `start_trace!`
- `stop_trace!`
- `wait_trace_step!`
- `authors`
- `help`

## Source

`pwn/log/log.rb`

## Verification

`PWN::Log::Log.respond_to?(:append)` after the
module is loaded. Read the source for parameter names.
