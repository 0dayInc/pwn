---
name: pwn-cloud-aws-cloudfront
description: Drive PWN::Cloud::AWS::CloudFront from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::CloudFront
  source: pwn/cloud/aws/cloud_front.rb
---

# PWN::Cloud::AWS::CloudFront

This module provides a client for making API requests to Amazon CloudFront.

## When to use

Call `PWN::Cloud::AWS::CloudFront` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/cloud_front.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::CloudFront.help
PWN::Cloud::AWS::CloudFront.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/cloud_front.rb`

## Verification

`PWN::Cloud::AWS::CloudFront.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
