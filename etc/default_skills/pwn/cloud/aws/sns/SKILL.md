---
name: pwn-cloud-aws-sns
description: Drive PWN::Cloud::AWS::SNS from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::SNS
  source: pwn/cloud/aws/sns.rb
---

# PWN::Cloud::AWS::SNS

This module provides a client for making API requests to Amazon Simple Notification Service.

## When to use

Call `PWN::Cloud::AWS::SNS` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/sns.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::SNS.help
PWN::Cloud::AWS::SNS.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/sns.rb`

## Verification

`PWN::Cloud::AWS::SNS.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
