---
name: pwn-cloud-aws-acm
description: Drive PWN::Cloud::AWS::ACM from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::ACM
  source: pwn/cloud/aws/acm.rb
---

# PWN::Cloud::AWS::ACM

This module provides a client for making API requests to AWS Certificate Manager.

## When to use

Call `PWN::Cloud::AWS::ACM` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/acm.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::ACM.help
PWN::Cloud::AWS::ACM.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/acm.rb`

## Verification

`PWN::Cloud::AWS::ACM.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
