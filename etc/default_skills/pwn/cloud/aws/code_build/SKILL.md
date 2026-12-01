---
name: pwn-cloud-aws-codebuild
description: Drive PWN::Cloud::AWS::CodeBuild from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::CodeBuild
  source: pwn/cloud/aws/code_build.rb
---

# PWN::Cloud::AWS::CodeBuild

This module provides a client for making API requests to AWS CodeBuild.

## When to use

Call `PWN::Cloud::AWS::CodeBuild` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/code_build.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::CodeBuild.help
PWN::Cloud::AWS::CodeBuild.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/code_build.rb`

## Verification

`PWN::Cloud::AWS::CodeBuild.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
