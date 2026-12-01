---
name: pwn-cloud-aws-kinesis
description: Drive PWN::Cloud::AWS::Kinesis from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::Kinesis
  source: pwn/cloud/aws/kinesis.rb
---

# PWN::Cloud::AWS::Kinesis

This module provides a client for making API requests to Amazon Kinesis.

## When to use

Call `PWN::Cloud::AWS::Kinesis` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/kinesis.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::Kinesis.help
PWN::Cloud::AWS::Kinesis.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/kinesis.rb`

## Verification

`PWN::Cloud::AWS::Kinesis.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
