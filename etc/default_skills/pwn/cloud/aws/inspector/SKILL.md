---
name: pwn-cloud-aws-inspector
description: Drive PWN::Cloud::AWS::Inspector from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::Inspector
  source: pwn/cloud/aws/inspector.rb
---

# PWN::Cloud::AWS::Inspector

This module provides a client for making API requests to Amazon Inspector.

## When to use

Call `PWN::Cloud::AWS::Inspector` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/inspector.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::Inspector.help
PWN::Cloud::AWS::Inspector.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/inspector.rb`

## Verification

`PWN::Cloud::AWS::Inspector.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
