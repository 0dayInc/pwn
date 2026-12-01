---
name: pwn-cloud-aws-elasticsearchservice
description: Drive PWN::Cloud::AWS::ElasticsearchService from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::ElasticsearchService
  source: pwn/cloud/aws/elasticsearch_service.rb
---

# PWN::Cloud::AWS::ElasticsearchService

This module provides a client for making API requests to Amazon Elasticsearch Service.

## When to use

Call `PWN::Cloud::AWS::ElasticsearchService` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/elasticsearch_service.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::ElasticsearchService.help
PWN::Cloud::AWS::ElasticsearchService.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/elasticsearch_service.rb`

## Verification

`PWN::Cloud::AWS::ElasticsearchService.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
