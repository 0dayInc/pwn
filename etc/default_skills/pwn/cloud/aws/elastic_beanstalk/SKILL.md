---
name: pwn-cloud-aws-elasticbeanstalk
description: Drive PWN::Cloud::AWS::ElasticBeanstalk from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::ElasticBeanstalk
  source: pwn/cloud/aws/elastic_beanstalk.rb
---

# PWN::Cloud::AWS::ElasticBeanstalk

This module provides a client for making API requests to AWS Elastic Beanstalk.

## When to use

Call `PWN::Cloud::AWS::ElasticBeanstalk` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/elastic_beanstalk.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::ElasticBeanstalk.help
PWN::Cloud::AWS::ElasticBeanstalk.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/elastic_beanstalk.rb`

## Verification

`PWN::Cloud::AWS::ElasticBeanstalk.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
