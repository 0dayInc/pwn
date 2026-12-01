---
name: pwn-isolate-cleanroom
description: Drive PWN::Isolate::Cleanroom from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Isolate::Cleanroom
  source: pwn/isolate/cleanroom.rb
---

# PWN::Isolate::Cleanroom

Disposable no-network execution; never falls back to host execution.

## When to use

Call `PWN::Isolate::Cleanroom` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/isolate/cleanroom.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Isolate::Cleanroom.help
PWN::Isolate::Cleanroom.run(opts)
```

## Public methods

- `run`
- `fuzz`
- `snapshot`
- `rollback`
- `authors`
- `help`

## Source

`pwn/isolate/cleanroom.rb`

## Verification

`PWN::Isolate::Cleanroom.respond_to?(:run)` after the
module is loaded. Read the source for parameter names.
