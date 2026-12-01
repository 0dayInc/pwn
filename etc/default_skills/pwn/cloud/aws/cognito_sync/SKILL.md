---
name: pwn-cloud-aws-cognitosync
description: Drive PWN::Cloud::AWS::CognitoSync from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::CognitoSync
  source: pwn/cloud/aws/cognito_sync.rb
---

# PWN::Cloud::AWS::CognitoSync

This module provides a client for making API requests to Amazon Cognito Sync.

## When to use

Call `PWN::Cloud::AWS::CognitoSync` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/cognito_sync.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::CognitoSync.help
PWN::Cloud::AWS::CognitoSync.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/cognito_sync.rb`

## Verification

`PWN::Cloud::AWS::CognitoSync.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
