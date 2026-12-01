---
name: pwn-cloud-aws-swf
description: Drive PWN::Cloud::AWS::SWF from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::SWF
  source: pwn/cloud/aws/swf.rb
---

# PWN::Cloud::AWS::SWF

This module provides a client for making API requests to Amazon Simple Workflow Service.

## When to use

Call `PWN::Cloud::AWS::SWF` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/swf.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::SWF.help
PWN::Cloud::AWS::SWF.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/swf.rb`

## Verification

`PWN::Cloud::AWS::SWF.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
