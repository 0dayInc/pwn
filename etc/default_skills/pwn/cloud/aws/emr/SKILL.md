---
name: pwn-cloud-aws-emr
description: Drive PWN::Cloud::AWS::EMR from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::EMR
  source: pwn/cloud/aws/emr.rb
---

# PWN::Cloud::AWS::EMR

This module provides a client for making API requests to Amazon Elastic MapReduce.

## When to use

Call `PWN::Cloud::AWS::EMR` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/emr.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::EMR.help
PWN::Cloud::AWS::EMR.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/emr.rb`

## Verification

`PWN::Cloud::AWS::EMR.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
