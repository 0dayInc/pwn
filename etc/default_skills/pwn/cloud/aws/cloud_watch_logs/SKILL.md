---
name: pwn-cloud-aws-cloudwatchlogs
description: Drive PWN::Cloud::AWS::CloudWatchLogs from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::CloudWatchLogs
  source: pwn/cloud/aws/cloud_watch_logs.rb
---

# PWN::Cloud::AWS::CloudWatchLogs

This module provides a client for making API requests to Amazon CloudWatch Logs.

## When to use

Call `PWN::Cloud::AWS::CloudWatchLogs` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/cloud_watch_logs.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::CloudWatchLogs.help
PWN::Cloud::AWS::CloudWatchLogs.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/cloud_watch_logs.rb`

## Verification

`PWN::Cloud::AWS::CloudWatchLogs.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
