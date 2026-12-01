---
name: pwn-cloud-aws-apigateway
description: Drive PWN::Cloud::AWS::APIGateway from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::APIGateway
  source: pwn/cloud/aws/api_gateway.rb
---

# PWN::Cloud::AWS::APIGateway

This module provides a client for making API requests to Amazon API Gateway.

## When to use

Call `PWN::Cloud::AWS::APIGateway` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/api_gateway.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::APIGateway.help
PWN::Cloud::AWS::APIGateway.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/api_gateway.rb`

## Verification

`PWN::Cloud::AWS::APIGateway.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
