---
name: pwn-cloud-aws-gamelift
description: Drive PWN::Cloud::AWS::GameLift from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::GameLift
  source: pwn/cloud/aws/game_lift.rb
---

# PWN::Cloud::AWS::GameLift

This module provides a client for making API requests to Amazon GameLift.

## When to use

Call `PWN::Cloud::AWS::GameLift` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/game_lift.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::GameLift.help
PWN::Cloud::AWS::GameLift.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/game_lift.rb`

## Verification

`PWN::Cloud::AWS::GameLift.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
