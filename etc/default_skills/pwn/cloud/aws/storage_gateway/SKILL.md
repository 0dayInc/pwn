---
name: pwn-cloud-aws-storagegateway
description: Drive PWN::Cloud::AWS::StorageGateway from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::StorageGateway
  source: pwn/cloud/aws/storage_gateway.rb
---

# PWN::Cloud::AWS::StorageGateway

This module provides a client for making API requests to AWS Storage Gateway.

## When to use

Call `PWN::Cloud::AWS::StorageGateway` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/storage_gateway.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::StorageGateway.help
PWN::Cloud::AWS::StorageGateway.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/storage_gateway.rb`

## Verification

`PWN::Cloud::AWS::StorageGateway.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
