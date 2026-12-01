---
name: pwn-cloud-azure
description: Drive PWN::Cloud::Azure from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::Azure
  source: pwn/cloud/azure.rb
---

# PWN::Cloud::Azure

Microsoft Azure enumeration namespace. No service modules are loaded yet.

## When to use

Call `PWN::Cloud::Azure` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/azure.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::Azure.help
PWN::Cloud::Azure.help(opts)
```

## Public methods

- `authors`
- `help`

## Source

`pwn/cloud/azure.rb`

## Verification

`PWN::Cloud::Azure.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
