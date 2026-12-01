---
name: pwn-cloud-aws-support
description: Drive PWN::Cloud::AWS::Support from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::Support
  source: pwn/cloud/aws/support.rb
---

# PWN::Cloud::AWS::Support

This module provides a client for making API requests to AWS Support.

## When to use

Call `PWN::Cloud::AWS::Support` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/support.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::Support.help
PWN::Cloud::AWS::Support.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/support.rb`

## Verification

`PWN::Cloud::AWS::Support.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
