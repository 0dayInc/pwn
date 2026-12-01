---
name: pwn-cloud-aws-kms
description: Drive PWN::Cloud::AWS::KMS from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::KMS
  source: pwn/cloud/aws/kms.rb
---

# PWN::Cloud::AWS::KMS

This module provides a client for making API requests to AWS Key Management Service.

## When to use

Call `PWN::Cloud::AWS::KMS` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/kms.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::KMS.help
PWN::Cloud::AWS::KMS.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/kms.rb`

## Verification

`PWN::Cloud::AWS::KMS.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
