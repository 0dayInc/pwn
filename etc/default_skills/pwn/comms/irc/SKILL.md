---
name: pwn-comms-irc
description: Drive PWN::Comms::IRC from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Comms::IRC
  source: pwn/comms/irc.rb
---

# PWN::Comms::IRC

This plugin was created to interact with IRC protocols

## When to use

Call `PWN::Comms::IRC` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/comms/irc.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Comms::IRC.help
PWN::Comms::IRC.connect(opts)
```

## Public methods

- `connect`
- `join`
- `names`
- `privmsg`
- `ping`
- `pong`
- `part`
- `quit`
- `listen`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/comms/irc.rb`

## Verification

`PWN::Comms::IRC.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
