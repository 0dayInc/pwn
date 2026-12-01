---
name: pwn-cloud-aws-applicationdiscoveryservice
description: Drive PWN::Cloud::AWS::ApplicationDiscoveryService from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::ApplicationDiscoveryService
  source: pwn/cloud/aws/application_discovery_service.rb
---

# PWN::Cloud::AWS::ApplicationDiscoveryService

This module provides a client for making API requests to AWS Application Discovery Service.

## When to use

Call `PWN::Cloud::AWS::ApplicationDiscoveryService` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/application_discovery_service.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::ApplicationDiscoveryService.help
PWN::Cloud::AWS::ApplicationDiscoveryService.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/application_discovery_service.rb`

## Verification

`PWN::Cloud::AWS::ApplicationDiscoveryService.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
