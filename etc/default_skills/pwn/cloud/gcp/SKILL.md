---
name: pwn-cloud-gcp
description: Drive PWN::Cloud::GCP from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Cloud::GCP
  source: pwn/cloud/gcp.rb
---

# PWN::Cloud::GCP

Google Cloud clients.

## When to use

Call `PWN::Cloud::GCP` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/cloud/gcp.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Cloud::GCP.help
PWN::Cloud::GCP.help(opts)
```

## Public methods

- `authors`
- `help`

## Source

`pwn/cloud/gcp.rb`

## Verification

`PWN::Cloud::GCP.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
