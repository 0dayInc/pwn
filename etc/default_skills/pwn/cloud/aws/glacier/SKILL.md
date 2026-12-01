---
name: pwn-cloud-aws-glacier
description: Drive PWN::Cloud::AWS::Glacier from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::Glacier
  source: pwn/cloud/aws/glacier.rb
---

# PWN::Cloud::AWS::Glacier

This module provides a client for making API requests to Amazon Glacier.

## When to use

Call `PWN::Cloud::AWS::Glacier` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/glacier.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::Glacier.help
PWN::Cloud::AWS::Glacier.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/glacier.rb`

## Verification

`PWN::Cloud::AWS::Glacier.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
