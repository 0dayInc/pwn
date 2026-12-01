---
name: pwn-runtime-stdio
description: Drive PWN::Runtime::Stdio from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Runtime::Stdio
  source: pwn/runtime/stdio.rb
---

# PWN::Runtime::Stdio

This plugin is a wrapper for the standard I/O functions in libc.

## When to use

Call `PWN::Runtime::Stdio` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/runtime/stdio.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Runtime::Stdio.help
PWN::Runtime::Stdio.available?(opts)
```

## Public methods

- `available?`
- `authors`
- `help`
- `printf`
- `puts`
- `scanf`

## Source

`pwn/runtime/stdio.rb`

## Verification

`PWN::Runtime::Stdio.respond_to?(:available?)` after the
module is loaded. Read the source for parameter names.
