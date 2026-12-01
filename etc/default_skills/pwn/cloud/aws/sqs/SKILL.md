---
name: pwn-cloud-aws-sqs
description: Drive PWN::Cloud::AWS::SQS from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::SQS
  source: pwn/cloud/aws/sqs.rb
---

# PWN::Cloud::AWS::SQS

This module provides a client for making API requests to Amazon Simple Queue Service.

## When to use

Call `PWN::Cloud::AWS::SQS` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/sqs.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::SQS.help
PWN::Cloud::AWS::SQS.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/sqs.rb`

## Verification

`PWN::Cloud::AWS::SQS.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
