---
name: pwn-cloud-aws-marketplacecommerceanalytics
description: Drive PWN::Cloud::AWS::MarketplaceCommerceAnalytics from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::MarketplaceCommerceAnalytics
  source: pwn/cloud/aws/marketplace_commerce_analytics.rb
---

# PWN::Cloud::AWS::MarketplaceCommerceAnalytics

This module provides a client for making API requests to AWS Marketplace Commerce Analytics.

## When to use

Call `PWN::Cloud::AWS::MarketplaceCommerceAnalytics` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/marketplace_commerce_analytics.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::MarketplaceCommerceAnalytics.help
PWN::Cloud::AWS::MarketplaceCommerceAnalytics.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/marketplace_commerce_analytics.rb`

## Verification

`PWN::Cloud::AWS::MarketplaceCommerceAnalytics.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
