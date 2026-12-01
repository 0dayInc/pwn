---
name: pwn-cloud-aws-importexport
description: Drive PWN::Cloud::AWS::ImportExport from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::ImportExport
  source: pwn/cloud/aws/import_export.rb
---

# PWN::Cloud::AWS::ImportExport

This module provides a client for making API requests to AWS Import/Export.

## When to use

Call `PWN::Cloud::AWS::ImportExport` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/import_export.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::ImportExport.help
PWN::Cloud::AWS::ImportExport.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/import_export.rb`

## Verification

`PWN::Cloud::AWS::ImportExport.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
