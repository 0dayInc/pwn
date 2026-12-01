---
name: pwn-cloud-aws-devicefarm
description: Drive PWN::Cloud::AWS::DeviceFarm from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::DeviceFarm
  source: pwn/cloud/aws/device_farm.rb
---

# PWN::Cloud::AWS::DeviceFarm

This module provides a client for making API requests to AWS Device Farm.

## When to use

Call `PWN::Cloud::AWS::DeviceFarm` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/device_farm.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::DeviceFarm.help
PWN::Cloud::AWS::DeviceFarm.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/device_farm.rb`

## Verification

`PWN::Cloud::AWS::DeviceFarm.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
