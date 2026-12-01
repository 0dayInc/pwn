---
name: pwn-recon-hunter
description: Drive PWN::Recon::Hunter from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Recon::Hunter
  source: pwn/recon/hunter.rb
---

# PWN::Recon::Hunter

This plugin is used for interacting w/ Hunter's REST API using the 'rest' browser type of PWN::HTTP::TransparentBrowser. This is based on the following Hunter API Specification: https://hunter.how/search-api

## When to use

Call `PWN::Recon::Hunter` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/recon/hunter.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Recon::Hunter.help
PWN::Recon::Hunter.search(opts)
```

## Public methods

- `search`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/recon/hunter.rb`

## Verification

`PWN::Recon::Hunter.respond_to?(:search)` after the
module is loaded. Read the source for parameter names.
