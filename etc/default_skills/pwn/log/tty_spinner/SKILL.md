---
name: pwn-log-ttyspinner
description: Drive PWN::Log::TTYSpinner from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Log::TTYSpinner
  source: pwn/log/tty_spinner.rb
---

# PWN::Log::TTYSpinner

Shared TTY::Spinner lifecycle for REST / AI calls. TTY::Spinner#stop marks @done and Thread#kills the auto_spin worker but does NOT join it. The worker is typically mid-sleep on its interval, so it stays alive long enough to write another frame (cursor col 1 + glyph) over the HTTP response / next PS1. #start owns the worker. #stop joins it. #halt_all! stops every live spinner so a missed ensure cannot leave dots on the TTY.

## When to use

Call `PWN::Log::TTYSpinner` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/log/tty_spinner.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Log::TTYSpinner.help
PWN::Log::TTYSpinner.start(opts)
```

## Public methods

- `start`
- `stop`
- `halt_all!`
- `authors`
- `help`

## Source

`pwn/log/tty_spinner.rb`

## Verification

`PWN::Log::TTYSpinner.respond_to?(:start)` after the
module is loaded. Read the source for parameter names.
