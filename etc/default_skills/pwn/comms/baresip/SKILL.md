---
name: pwn-comms-baresip
description: Drive PWN::Comms::BareSIP from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Comms::BareSIP
  source: pwn/comms/baresip.rb
---

# PWN::Comms::BareSIP

This plugin is used for interacting w/ baresip over a screen session.

## When to use

Call `PWN::Comms::BareSIP` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/comms/baresip.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Comms::BareSIP.help
PWN::Comms::BareSIP.start(opts)
```

## Public methods

- `start`
- `baresip_exec`
- `stop`
- `parse_target_file`
- `apply_src_num_rules`
- `dial_target_in_list`
- `recon`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/comms/baresip.rb`

## Verification

`PWN::Comms::BareSIP.respond_to?(:start)` after the
module is loaded. Read the source for parameter names.
