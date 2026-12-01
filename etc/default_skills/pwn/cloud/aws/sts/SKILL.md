---
name: pwn-cloud-aws-sts
description: Drive PWN::Cloud::AWS::STS from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::STS
  source: pwn/cloud/aws/sts.rb
---

# PWN::Cloud::AWS::STS

This module provides a client for making API requests to AWS Security Token Service.

## When to use

Call `PWN::Cloud::AWS::STS` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/sts.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::STS.help
PWN::Cloud::AWS::STS.get_temp_credentials(opts)
```

## Public methods

- `get_temp_credentials`
- `authors`
- `help`

## Source

`pwn/cloud/aws/sts.rb`

## Verification

`PWN::Cloud::AWS::STS.respond_to?(:get_temp_credentials)` after the
module is loaded. Read the source for parameter names.
