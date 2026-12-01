---
name: pwn-cloud-aws-iam
description: Drive PWN::Cloud::AWS::IAM from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::IAM
  source: pwn/cloud/aws/iam.rb
---

# PWN::Cloud::AWS::IAM

This module provides a client for making API requests to AWS Identity and Access Management.

## When to use

Call `PWN::Cloud::AWS::IAM` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/iam.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::IAM.help
PWN::Cloud::AWS::IAM.connect(opts)
```

## Public methods

- `connect`
- `decode_key`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/iam.rb`

## Verification

`PWN::Cloud::AWS::IAM.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
