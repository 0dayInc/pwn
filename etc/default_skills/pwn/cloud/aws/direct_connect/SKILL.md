---
name: pwn-cloud-aws-directconnect
description: Drive PWN::Cloud::AWS::DirectConnect from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::DirectConnect
  source: pwn/cloud/aws/direct_connect.rb
---

# PWN::Cloud::AWS::DirectConnect

This module provides a client for making API requests to AWS Direct Connect.

## When to use

Call `PWN::Cloud::AWS::DirectConnect` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/direct_connect.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::DirectConnect.help
PWN::Cloud::AWS::DirectConnect.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/direct_connect.rb`

## Verification

`PWN::Cloud::AWS::DirectConnect.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
