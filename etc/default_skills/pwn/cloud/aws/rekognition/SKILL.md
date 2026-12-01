---
name: pwn-cloud-aws-rekognition
description: Drive PWN::Cloud::AWS::Rekognition from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::Rekognition
  source: pwn/cloud/aws/rekognition.rb
---

# PWN::Cloud::AWS::Rekognition

This module provides a client for making API requests to Amazon Rekognition.

## When to use

Call `PWN::Cloud::AWS::Rekognition` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/rekognition.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::Rekognition.help
PWN::Cloud::AWS::Rekognition.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/rekognition.rb`

## Verification

`PWN::Cloud::AWS::Rekognition.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
