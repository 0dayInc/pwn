---
name: pwn-cloud-aws-shield
description: Drive PWN::Cloud::AWS::Shield from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::Shield
  source: pwn/cloud/aws/shield.rb
---

# PWN::Cloud::AWS::Shield

This module provides a client for making API requests to AWS Shield.

## When to use

Call `PWN::Cloud::AWS::Shield` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/shield.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::Shield.help
PWN::Cloud::AWS::Shield.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/shield.rb`

## Verification

`PWN::Cloud::AWS::Shield.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
