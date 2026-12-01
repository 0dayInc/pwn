---
name: pwn-cloud-aws-lambda
description: Drive PWN::Cloud::AWS::Lambda from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::Lambda
  source: pwn/cloud/aws/lambda.rb
---

# PWN::Cloud::AWS::Lambda

This module provides a client for making API requests to AWS Lambda.

## When to use

Call `PWN::Cloud::AWS::Lambda` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/lambda.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::Lambda.help
PWN::Cloud::AWS::Lambda.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/lambda.rb`

## Verification

`PWN::Cloud::AWS::Lambda.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
