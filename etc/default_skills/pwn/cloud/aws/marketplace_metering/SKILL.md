---
name: pwn-cloud-aws-marketplacemetering
description: Drive PWN::Cloud::AWS::MarketplaceMetering from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::MarketplaceMetering
  source: pwn/cloud/aws/marketplace_metering.rb
---

# PWN::Cloud::AWS::MarketplaceMetering

This module provides a client for making API requests to AWSMarketplace Metering.

## When to use

Call `PWN::Cloud::AWS::MarketplaceMetering` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/marketplace_metering.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::MarketplaceMetering.help
PWN::Cloud::AWS::MarketplaceMetering.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/marketplace_metering.rb`

## Verification

`PWN::Cloud::AWS::MarketplaceMetering.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
