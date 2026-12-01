---
name: pwn-cloud-aws-snowball
description: Drive PWN::Cloud::AWS::Snowball from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::Snowball
  source: pwn/cloud/aws/snowball.rb
---

# PWN::Cloud::AWS::Snowball

This module provides a client for making API requests to Amazon Import/Export Snowball.

## When to use

Call `PWN::Cloud::AWS::Snowball` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/snowball.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::Snowball.help
PWN::Cloud::AWS::Snowball.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/snowball.rb`

## Verification

`PWN::Cloud::AWS::Snowball.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
