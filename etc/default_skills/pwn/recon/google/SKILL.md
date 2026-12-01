---
name: pwn-recon-google
description: Drive PWN::Recon::Google from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Recon::Google
  source: pwn/recon/google.rb
---

# PWN::Recon::Google

This plugin supports Google actions.

## When to use

Call `PWN::Recon::Google` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/recon/google.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Recon::Google.help
PWN::Recon::Google.open(opts)
```

## Public methods

- `open`
- `search`
- `search_linkedin_for_employees_by_company`
- `close`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/recon/google.rb`

## Verification

`PWN::Recon::Google.respond_to?(:open)` after the
module is loaded. Read the source for parameter names.
