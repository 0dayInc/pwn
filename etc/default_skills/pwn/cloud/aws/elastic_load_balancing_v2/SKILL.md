---
name: pwn-cloud-aws-elasticloadbalancingv2
description: Drive PWN::Cloud::AWS::ElasticLoadBalancingV2 from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::ElasticLoadBalancingV2
  source: pwn/cloud/aws/elastic_load_balancing_v2.rb
---

# PWN::Cloud::AWS::ElasticLoadBalancingV2

This module provides a client for making API requests to Elastic Load Balancing.

## When to use

Call `PWN::Cloud::AWS::ElasticLoadBalancingV2` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/elastic_load_balancing_v2.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::ElasticLoadBalancingV2.help
PWN::Cloud::AWS::ElasticLoadBalancingV2.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/elastic_load_balancing_v2.rb`

## Verification

`PWN::Cloud::AWS::ElasticLoadBalancingV2.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
