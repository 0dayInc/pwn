---
name: pwn-cloud-aws-efs
description: Drive PWN::Cloud::AWS::EFS from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::EFS
  source: pwn/cloud/aws/efs.rb
---

# PWN::Cloud::AWS::EFS

This module provides a client for making API requests to Amazon Elastic File System.

## When to use

Call `PWN::Cloud::AWS::EFS` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/efs.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::EFS.help
PWN::Cloud::AWS::EFS.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/efs.rb`

## Verification

`PWN::Cloud::AWS::EFS.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
