---
name: pwn-cloud-aws-cloudwatchevents
description: Drive PWN::Cloud::AWS::CloudWatchEvents from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::CloudWatchEvents
  source: pwn/cloud/aws/cloud_watch_events.rb
---

# PWN::Cloud::AWS::CloudWatchEvents

This module provides a client for making API requests to Amazon CloudWatch Events.

## When to use

Call `PWN::Cloud::AWS::CloudWatchEvents` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/cloud_watch_events.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::CloudWatchEvents.help
PWN::Cloud::AWS::CloudWatchEvents.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/cloud_watch_events.rb`

## Verification

`PWN::Cloud::AWS::CloudWatchEvents.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
