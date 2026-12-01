---
name: pwn-cloud-aws-cognitoidentity
description: Drive PWN::Cloud::AWS::CognitoIdentity from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::CognitoIdentity
  source: pwn/cloud/aws/cognito_identity.rb
---

# PWN::Cloud::AWS::CognitoIdentity

This module provides a client for making API requests to Amazon Cognito Identity.

## When to use

Call `PWN::Cloud::AWS::CognitoIdentity` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/cognito_identity.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::CognitoIdentity.help
PWN::Cloud::AWS::CognitoIdentity.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/cognito_identity.rb`

## Verification

`PWN::Cloud::AWS::CognitoIdentity.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
