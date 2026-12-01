---
name: pwn-cloud-aws-ses
description: Drive PWN::Cloud::AWS::SES from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::SES
  source: pwn/cloud/aws/ses.rb
---

# PWN::Cloud::AWS::SES

This module provides a client for making API requests to Amazon Simple Email Service.

## When to use

Call `PWN::Cloud::AWS::SES` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/ses.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::SES.help
PWN::Cloud::AWS::SES.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/ses.rb`

## Verification

`PWN::Cloud::AWS::SES.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
