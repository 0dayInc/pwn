---
name: pwn-cloud-aws-servicecatalog
description: Drive PWN::Cloud::AWS::ServiceCatalog from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::ServiceCatalog
  source: pwn/cloud/aws/service_catalog.rb
---

# PWN::Cloud::AWS::ServiceCatalog

This module provides a client for making API requests to AWS Service Catalog.

## When to use

Call `PWN::Cloud::AWS::ServiceCatalog` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/service_catalog.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::ServiceCatalog.help
PWN::Cloud::AWS::ServiceCatalog.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/service_catalog.rb`

## Verification

`PWN::Cloud::AWS::ServiceCatalog.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
