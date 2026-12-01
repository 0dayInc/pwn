---
name: pwn-net-tor
description: Drive PWN::Net::Tor from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Net::Tor
  source: pwn/net/tor.rb
---

# PWN::Net::Tor

This plugin processes images into readable text

## When to use

Call `PWN::Net::Tor` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/net/tor.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Net::Tor.help
PWN::Net::Tor.start(opts)
```

## Public methods

- `start`
- `switch_exit_node`
- `stop`
- `authors`
- `help`

## Source

`pwn/net/tor.rb`

## Verification

`PWN::Net::Tor.respond_to?(:start)` after the
module is loaded. Read the source for parameter names.
