---
name: pwn-cloud-aws-batch
description: Drive PWN::Cloud::AWS::Batch from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::Batch
  source: pwn/cloud/aws/batch.rb
---

# PWN::Cloud::AWS::Batch

This module provides a client for making API requests to AWS Batch.

## When to use

Call `PWN::Cloud::AWS::Batch` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/batch.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::Batch.help
PWN::Cloud::AWS::Batch.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/batch.rb`

## Verification

`PWN::Cloud::AWS::Batch.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
