---
name: pwn-cloud-aws-ecr
description: Drive PWN::Cloud::AWS::ECR from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::ECR
  source: pwn/cloud/aws/ecr.rb
---

# PWN::Cloud::AWS::ECR

This module provides a client for making API requests to Amazon EC2 Container Registry.

## When to use

Call `PWN::Cloud::AWS::ECR` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/ecr.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::ECR.help
PWN::Cloud::AWS::ECR.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/ecr.rb`

## Verification

`PWN::Cloud::AWS::ECR.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
