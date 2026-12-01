---
name: pwn-cloud-aws-directoryservice
description: Drive PWN::Cloud::AWS::DirectoryService from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::DirectoryService
  source: pwn/cloud/aws/directory_service.rb
---

# PWN::Cloud::AWS::DirectoryService

This module provides a client for making API requests to AWS Directory Service.

## When to use

Call `PWN::Cloud::AWS::DirectoryService` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/directory_service.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::DirectoryService.help
PWN::Cloud::AWS::DirectoryService.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/directory_service.rb`

## Verification

`PWN::Cloud::AWS::DirectoryService.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
