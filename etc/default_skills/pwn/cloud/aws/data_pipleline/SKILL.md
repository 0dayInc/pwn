---
name: pwn-cloud-aws-datapipeline
description: Drive PWN::Cloud::AWS::DataPipeline from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::DataPipeline
  source: pwn/cloud/aws/data_pipleline.rb
---

# PWN::Cloud::AWS::DataPipeline

This module provides a client for making API requests to AWS Data Pipeline.

## When to use

Call `PWN::Cloud::AWS::DataPipeline` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/data_pipleline.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::DataPipeline.help
PWN::Cloud::AWS::DataPipeline.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/data_pipleline.rb`

## Verification

`PWN::Cloud::AWS::DataPipeline.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
