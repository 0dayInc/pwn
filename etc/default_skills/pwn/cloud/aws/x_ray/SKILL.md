---
name: pwn-cloud-aws-xray
description: Drive PWN::Cloud::AWS::XRay from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::XRay
  source: pwn/cloud/aws/x_ray.rb
---

# PWN::Cloud::AWS::XRay

This module provides a client for making API requests to AWS X-Ray.

## When to use

Call `PWN::Cloud::AWS::XRay` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/x_ray.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::XRay.help
PWN::Cloud::AWS::XRay.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/x_ray.rb`

## Verification

`PWN::Cloud::AWS::XRay.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
