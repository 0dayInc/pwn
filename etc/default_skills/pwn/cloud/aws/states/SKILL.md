---
name: pwn-cloud-aws-states
description: Drive PWN::Cloud::AWS::States from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::States
  source: pwn/cloud/aws/states.rb
---

# PWN::Cloud::AWS::States

This module provides a client for making API requests to Amazon Elastic Compute Cloud.

## When to use

Call `PWN::Cloud::AWS::States` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/states.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::States.help
PWN::Cloud::AWS::States.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/states.rb`

## Verification

`PWN::Cloud::AWS::States.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
