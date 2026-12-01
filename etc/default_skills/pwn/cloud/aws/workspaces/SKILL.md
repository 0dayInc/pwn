---
name: pwn-cloud-aws-workspaces
description: Drive PWN::Cloud::AWS::Workspaces from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::Workspaces
  source: pwn/cloud/aws/workspaces.rb
---

# PWN::Cloud::AWS::Workspaces

This module provides a client for making API requests to Amazon WorkSpaces.

## When to use

Call `PWN::Cloud::AWS::Workspaces` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/workspaces.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::Workspaces.help
PWN::Cloud::AWS::Workspaces.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/workspaces.rb`

## Verification

`PWN::Cloud::AWS::Workspaces.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
