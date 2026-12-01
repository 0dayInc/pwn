---
name: pwn-cloud-aws-codecommit
description: Drive PWN::Cloud::AWS::CodeCommit from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::CodeCommit
  source: pwn/cloud/aws/code_commit.rb
---

# PWN::Cloud::AWS::CodeCommit

This module provides a client for making API requests to AWS CodeCommit.

## When to use

Call `PWN::Cloud::AWS::CodeCommit` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/code_commit.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::CodeCommit.help
PWN::Cloud::AWS::CodeCommit.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/code_commit.rb`

## Verification

`PWN::Cloud::AWS::CodeCommit.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
