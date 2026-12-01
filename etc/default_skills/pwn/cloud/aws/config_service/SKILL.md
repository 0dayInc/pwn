---
name: pwn-cloud-aws-configservice
description: Drive PWN::Cloud::AWS::ConfigService from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::ConfigService
  source: pwn/cloud/aws/config_service.rb
---

# PWN::Cloud::AWS::ConfigService

This module provides a client for making API requests to AWS Config.

## When to use

Call `PWN::Cloud::AWS::ConfigService` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/config_service.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::ConfigService.help
PWN::Cloud::AWS::ConfigService.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/config_service.rb`

## Verification

`PWN::Cloud::AWS::ConfigService.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
