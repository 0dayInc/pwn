---
name: pwn-cloud-aws-redshift
description: Drive PWN::Cloud::AWS::Redshift from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::Redshift
  source: pwn/cloud/aws/redshift.rb
---

# PWN::Cloud::AWS::Redshift

This module provides a client for making API requests to Amazon Redshift.

## When to use

Call `PWN::Cloud::AWS::Redshift` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/redshift.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::Redshift.help
PWN::Cloud::AWS::Redshift.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/redshift.rb`

## Verification

`PWN::Cloud::AWS::Redshift.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
