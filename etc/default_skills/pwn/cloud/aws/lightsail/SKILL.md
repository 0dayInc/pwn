---
name: pwn-cloud-aws-lightsail
description: Drive PWN::Cloud::AWS::Lightsail from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::Lightsail
  source: pwn/cloud/aws/lightsail.rb
---

# PWN::Cloud::AWS::Lightsail

This module provides a client for making API requests to Amazon Lightsail.

## When to use

Call `PWN::Cloud::AWS::Lightsail` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/lightsail.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::Lightsail.help
PWN::Cloud::AWS::Lightsail.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/lightsail.rb`

## Verification

`PWN::Cloud::AWS::Lightsail.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
