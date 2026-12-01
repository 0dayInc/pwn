---
name: pwn-fuzz-fuzz
description: Drive PWN::Fuzz::Fuzz from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Fuzz::Fuzz
  source: pwn/fuzz/fuzz.rb
---

# PWN::Fuzz::Fuzz

This plugin was created to support fuzzing various networking protocols. A request template with fuzz delimiters is combined with a payload and optional layered encodings, then replayed over TCP/UDP (optionally TLS).

## When to use

Call `PWN::Fuzz::Fuzz` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/fuzz/fuzz.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Fuzz::Fuzz.help
PWN::Fuzz::Fuzz.socket(opts)
```

## Public methods

- `socket`
- `http`
- `file_format`
- `triage`
- `authors`
- `help`

## Source

`pwn/fuzz/fuzz.rb`

## Verification

`PWN::Fuzz::Fuzz.respond_to?(:socket)` after the
module is loaded. Read the source for parameter names.
