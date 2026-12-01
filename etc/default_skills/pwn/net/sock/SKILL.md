---
name: pwn-net-sock
description: Drive PWN::Net::Sock from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Net::Sock
  source: pwn/net/sock.rb
---

# PWN::Net::Sock

This plugin was created to support fuzzing various networking protocols

## When to use

Call `PWN::Net::Sock` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/net/sock.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Net::Sock.help
PWN::Net::Sock.connect(opts)
```

## Public methods

- `connect`
- `get_random_unused_port`
- `check_port_in_use`
- `listen`
- `get_tls_cert`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/net/sock.rb`

## Verification

`PWN::Net::Sock.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
