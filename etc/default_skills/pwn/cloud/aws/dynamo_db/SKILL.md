---
name: pwn-cloud-aws-dynamodb
description: Drive PWN::Cloud::AWS::DynamoDB from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::DynamoDB
  source: pwn/cloud/aws/dynamo_db.rb
---

# PWN::Cloud::AWS::DynamoDB

This module provides a client for making API requests to Amazon DynamoDB.

## When to use

Call `PWN::Cloud::AWS::DynamoDB` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/dynamo_db.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::DynamoDB.help
PWN::Cloud::AWS::DynamoDB.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/dynamo_db.rb`

## Verification

`PWN::Cloud::AWS::DynamoDB.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
