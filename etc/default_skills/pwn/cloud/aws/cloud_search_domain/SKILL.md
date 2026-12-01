---
name: pwn-cloud-aws-cloudsearchdomain
description: Drive PWN::Cloud::AWS::CloudSearchDomain from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::AWS::CloudSearchDomain
  source: pwn/cloud/aws/cloud_search_domain.rb
---

# PWN::Cloud::AWS::CloudSearchDomain

Returns a client suitable for making requests against a CloudSearch domain.

## When to use

Call `PWN::Cloud::AWS::CloudSearchDomain` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/aws/cloud_search_domain.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::AWS::CloudSearchDomain.help
PWN::Cloud::AWS::CloudSearchDomain.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/cloud/aws/cloud_search_domain.rb`

## Verification

`PWN::Cloud::AWS::CloudSearchDomain.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
