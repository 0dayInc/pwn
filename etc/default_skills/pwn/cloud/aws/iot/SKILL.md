---
name: pwn-cloud-aws-iot
description: Drive PWN::Cloud::AWS::IoT from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::IoT
  source: pwn/cloud/aws/iot.rb
---

# PWN::Cloud::AWS::IoT

This module provides a client for making API requests to AWS IoT.

## When to use

Call `PWN::Cloud::AWS::IoT` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/iot.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::IoT.help
PWN::Cloud::AWS::IoT.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/iot.rb`

## Verification

`PWN::Cloud::AWS::IoT.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
