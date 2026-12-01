---
name: pwn-cloud-aws-cloudtrail
description: Drive PWN::Cloud::AWS::CloudTrail from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::CloudTrail
  source: pwn/cloud/aws/cloud_trail.rb
---

# PWN::Cloud::AWS::CloudTrail

This module provides a client for making API requests to AWS CloudTrail.

## When to use

Call `PWN::Cloud::AWS::CloudTrail` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/cloud_trail.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::CloudTrail.help
PWN::Cloud::AWS::CloudTrail.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/cloud_trail.rb`

## Verification

`PWN::Cloud::AWS::CloudTrail.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
