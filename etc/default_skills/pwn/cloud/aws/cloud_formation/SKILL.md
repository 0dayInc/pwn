---
name: pwn-cloud-aws-cloudformation
description: Drive PWN::Cloud::AWS::CloudFormation from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::CloudFormation
  source: pwn/cloud/aws/cloud_formation.rb
---

# PWN::Cloud::AWS::CloudFormation

This module provides a client for making API requests to AWS CloudFormation.

## When to use

Call `PWN::Cloud::AWS::CloudFormation` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/cloud_formation.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::CloudFormation.help
PWN::Cloud::AWS::CloudFormation.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/cloud_formation.rb`

## Verification

`PWN::Cloud::AWS::CloudFormation.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
