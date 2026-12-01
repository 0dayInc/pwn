---
name: pwn-cloud-aws-cloudwatch
description: Drive PWN::Cloud::AWS::CloudWatch from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::CloudWatch
  source: pwn/cloud/aws/cloud_watch.rb
---

# PWN::Cloud::AWS::CloudWatch

This module provides a client for making API requests to Amazon CloudWatch.

## When to use

Call `PWN::Cloud::AWS::CloudWatch` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/cloud_watch.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::CloudWatch.help
PWN::Cloud::AWS::CloudWatch.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/cloud_watch.rb`

## Verification

`PWN::Cloud::AWS::CloudWatch.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
