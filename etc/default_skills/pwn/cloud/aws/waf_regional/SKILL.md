---
name: pwn-cloud-aws-wafregional
description: Drive PWN::Cloud::AWS::WAFRegional from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::WAFRegional
  source: pwn/cloud/aws/waf_regional.rb
---

# PWN::Cloud::AWS::WAFRegional

This module provides a client for making API requests to AWS WAF Regional.

## When to use

Call `PWN::Cloud::AWS::WAFRegional` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/waf_regional.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::WAFRegional.help
PWN::Cloud::AWS::WAFRegional.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/waf_regional.rb`

## Verification

`PWN::Cloud::AWS::WAFRegional.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
