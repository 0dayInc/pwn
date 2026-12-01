---
name: pwn-cloud-aws-pinpoint
description: Drive PWN::Cloud::AWS::Pinpoint from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::Pinpoint
  source: pwn/cloud/aws/pinpoint.rb
---

# PWN::Cloud::AWS::Pinpoint

This module provides a client for making API requests to Amazon Elastic Compute Cloud.

## When to use

Call `PWN::Cloud::AWS::Pinpoint` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/pinpoint.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::Pinpoint.help
PWN::Cloud::AWS::Pinpoint.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/pinpoint.rb`

## Verification

`PWN::Cloud::AWS::Pinpoint.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
