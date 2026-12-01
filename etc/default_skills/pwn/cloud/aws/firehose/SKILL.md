---
name: pwn-cloud-aws-firehose
description: Drive PWN::Cloud::AWS::Firehose from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::Firehose
  source: pwn/cloud/aws/firehose.rb
---

# PWN::Cloud::AWS::Firehose

This module provides a client for making API requests to Amazon Kinesis Firehose.

## When to use

Call `PWN::Cloud::AWS::Firehose` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/firehose.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::Firehose.help
PWN::Cloud::AWS::Firehose.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/firehose.rb`

## Verification

`PWN::Cloud::AWS::Firehose.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
