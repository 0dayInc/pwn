---
name: pwn-cloud-aws-lex
description: Drive PWN::Cloud::AWS::Lex from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::Lex
  source: pwn/cloud/aws/lex.rb
---

# PWN::Cloud::AWS::Lex

This module provides a client for making API requests to Amazon Lex Runtime Service.

## When to use

Call `PWN::Cloud::AWS::Lex` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/lex.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::Lex.help
PWN::Cloud::AWS::Lex.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/lex.rb`

## Verification

`PWN::Cloud::AWS::Lex.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
