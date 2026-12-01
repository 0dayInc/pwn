---
name: pwn-cloud-aws-codedeploy
description: Drive PWN::Cloud::AWS::CodeDeploy from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::CodeDeploy
  source: pwn/cloud/aws/code_deploy.rb
---

# PWN::Cloud::AWS::CodeDeploy

This module provides a client for making API requests to AWS CodeDeploy.

## When to use

Call `PWN::Cloud::AWS::CodeDeploy` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/code_deploy.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::CodeDeploy.help
PWN::Cloud::AWS::CodeDeploy.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/code_deploy.rb`

## Verification

`PWN::Cloud::AWS::CodeDeploy.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
