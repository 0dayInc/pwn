---
name: pwn-re-processtube
description: Drive PWN::RE::ProcessTube from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::RE::ProcessTube
  source: pwn/re/process_tube.rb
---

# PWN::RE::ProcessTube

PTY.spawn tube: sendline/recvuntil/recvline, persisted across pwn_eval.

## When to use

Call `PWN::RE::ProcessTube` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/re/process_tube.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::RE::ProcessTube.help
PWN::RE::ProcessTube.required_bins(opts)
```

## Public methods

- `required_bins`
- `spawn`
- `connect`
- `send_line`
- `sendline`
- `recv`
- `write_line`
- `recvuntil`
- `recvline`
- `close`
- `send_raw`
- `register`
- `expect`
- `stream`
- `reap_orphans`
- `list`
- `kill`
- `authors`
- `help`

## Source

`pwn/re/process_tube.rb`

## Verification

`PWN::RE::ProcessTube.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
