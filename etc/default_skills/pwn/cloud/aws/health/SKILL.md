---
name: pwn-cloud-aws-health
description: Drive PWN::Cloud::AWS::Health from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::Health
  source: pwn/cloud/aws/health.rb
---

# PWN::Cloud::AWS::Health

This module provides a client for making API requests to AWS Health APIs and Notifications.

## When to use

Call `PWN::Cloud::AWS::Health` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/health.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::Health.help
PWN::Cloud::AWS::Health.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/health.rb`

## Verification

`PWN::Cloud::AWS::Health.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
