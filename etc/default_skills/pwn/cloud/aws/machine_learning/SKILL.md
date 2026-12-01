---
name: pwn-cloud-aws-machinelearning
description: Drive PWN::Cloud::AWS::MachineLearning from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::MachineLearning
  source: pwn/cloud/aws/machine_learning.rb
---

# PWN::Cloud::AWS::MachineLearning

This module provides a client for making API requests to Amazon Machine Learning.

## When to use

Call `PWN::Cloud::AWS::MachineLearning` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/machine_learning.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::MachineLearning.help
PWN::Cloud::AWS::MachineLearning.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/machine_learning.rb`

## Verification

`PWN::Cloud::AWS::MachineLearning.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
