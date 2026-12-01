---
name: pwn-cloud-aws-cognitoidentityprovider
description: Drive PWN::Cloud::AWS::CognitoIdentityProvider from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::CognitoIdentityProvider
  source: pwn/cloud/aws/cognito_identity_provider.rb
---

# PWN::Cloud::AWS::CognitoIdentityProvider

This module provides a client for making API requests to Amazon Cognito Identity Provider.

## When to use

Call `PWN::Cloud::AWS::CognitoIdentityProvider` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/cognito_identity_provider.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::CognitoIdentityProvider.help
PWN::Cloud::AWS::CognitoIdentityProvider.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/cognito_identity_provider.rb`

## Verification

`PWN::Cloud::AWS::CognitoIdentityProvider.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
