---
name: pwn-cloud-aws-databasemigrationservice
description: Drive PWN::Cloud::AWS::DatabaseMigrationService from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::DatabaseMigrationService
  source: pwn/cloud/aws/database_migration_service.rb
---

# PWN::Cloud::AWS::DatabaseMigrationService

This module provides a client for making API requests to AWS Database Migration Service.

## When to use

Call `PWN::Cloud::AWS::DatabaseMigrationService` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/database_migration_service.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::DatabaseMigrationService.help
PWN::Cloud::AWS::DatabaseMigrationService.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/database_migration_service.rb`

## Verification

`PWN::Cloud::AWS::DatabaseMigrationService.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
