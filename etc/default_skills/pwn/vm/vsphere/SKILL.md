---
name: pwn-vm-vsphere
description: Drive PWN::VM::Vsphere from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::VM::Vsphere
  source: pwn/vm/vsphere.rb
---

# PWN::VM::Vsphere

This plugin is used for interacting w/ VMware ESXI's REST API

## When to use

Call `PWN::VM::Vsphere` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/vm/vsphere.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::VM::Vsphere.help
PWN::VM::Vsphere.login(opts)
```

## Public methods

- `login`
- `logout`
- `authors`
- `help`

## Source

`pwn/vm/vsphere.rb`

## Verification

`PWN::VM::Vsphere.respond_to?(:login)` after the
module is loaded. Read the source for parameter names.
