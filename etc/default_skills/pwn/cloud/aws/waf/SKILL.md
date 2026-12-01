---
name: pwn-cloud-aws-waf
description: Drive PWN::Cloud::AWS::WAF from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::WAF
  source: pwn/cloud/aws/waf.rb
---

# PWN::Cloud::AWS::WAF

This module provides a client for making API requests to AWS WAF.

## When to use

Call `PWN::Cloud::AWS::WAF` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/waf.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::WAF.help
PWN::Cloud::AWS::WAF.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/waf.rb`

## Verification

`PWN::Cloud::AWS::WAF.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
