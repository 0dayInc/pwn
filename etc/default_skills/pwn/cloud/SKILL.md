---
name: pwn-cloud
description: Drive PWN::Cloud from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud
  source: pwn/cloud.rb
---

# PWN::Cloud

Cloud provider namespaces. Service clients live under the provider module.

## When to use

Call `PWN::Cloud` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud.help
PWN::Cloud.help(opts)
```

## Public methods

- `authors`
- `help`

## Source

`pwn/cloud.rb`

## Verification

`PWN::Cloud.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
