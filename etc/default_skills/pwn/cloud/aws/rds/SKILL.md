---
name: pwn-cloud-aws-rds
description: Drive PWN::Cloud::AWS::RDS from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::RDS
  source: pwn/cloud/aws/rds.rb
---

# PWN::Cloud::AWS::RDS

This module provides a client for making API requests to Amazon Relational Database Service.

## When to use

Call `PWN::Cloud::AWS::RDS` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/rds.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::RDS.help
PWN::Cloud::AWS::RDS.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/rds.rb`

## Verification

`PWN::Cloud::AWS::RDS.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
