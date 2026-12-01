---
name: pwn-http-urischeme
description: Drive PWN::HTTP::URIScheme from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::HTTP::URIScheme
  source: pwn/http/uri_scheme.rb
---

# PWN::HTTP::URIScheme

This plugin provides useful credit card capabilities

## When to use

Call `PWN::HTTP::URIScheme` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/http/uri_scheme.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::HTTP::URIScheme.help
PWN::HTTP::URIScheme.list_all_known(opts)
```

## Public methods

- `list_all_known`
- `authors`
- `help`

## Source

`pwn/http/uri_scheme.rb`

## Verification

`PWN::HTTP::URIScheme.respond_to?(:list_all_known)` after the
module is loaded. Read the source for parameter names.
