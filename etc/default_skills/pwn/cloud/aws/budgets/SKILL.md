---
name: pwn-cloud-aws-budgets
description: Drive PWN::Cloud::AWS::Budgets from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::Budgets
  source: pwn/cloud/aws/budgets.rb
---

# PWN::Cloud::AWS::Budgets

This module provides a client for making API requests to AWS Budgets.

## When to use

Call `PWN::Cloud::AWS::Budgets` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/budgets.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::Budgets.help
PWN::Cloud::AWS::Budgets.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/budgets.rb`

## Verification

`PWN::Cloud::AWS::Budgets.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
