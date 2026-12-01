---
name: pwn-cloud-aws-ssm
description: Drive PWN::Cloud::AWS::SSM from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::SSM
  source: pwn/cloud/aws/ssm.rb
---

# PWN::Cloud::AWS::SSM

This module provides a client for making API requests to Amazon Simple Systems Management Service.

## When to use

Call `PWN::Cloud::AWS::SSM` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/ssm.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::SSM.help
PWN::Cloud::AWS::SSM.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/ssm.rb`

## Verification

`PWN::Cloud::AWS::SSM.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
