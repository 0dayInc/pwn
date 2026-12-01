---
name: pwn-cloud-aws-elasticache
description: Drive PWN::Cloud::AWS::ElastiCache from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::ElastiCache
  source: pwn/cloud/aws/elasti_cache.rb
---

# PWN::Cloud::AWS::ElastiCache

This module provides a client for making API requests to Amazon ElastiCache.

## When to use

Call `PWN::Cloud::AWS::ElastiCache` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/elasti_cache.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::ElastiCache.help
PWN::Cloud::AWS::ElastiCache.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/elasti_cache.rb`

## Verification

`PWN::Cloud::AWS::ElastiCache.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
