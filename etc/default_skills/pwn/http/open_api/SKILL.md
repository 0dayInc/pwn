---
name: pwn-http-openapi
description: Drive PWN::HTTP::OpenAPI from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::HTTP::OpenAPI
  source: pwn/http/open_api.rb
---

# PWN::HTTP::OpenAPI

Module to interact with OpenAPI specifications, merging multiple specs while resolving schema dependencies and ensuring OpenAPI compliance.

## When to use

Call `PWN::HTTP::OpenAPI` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/http/open_api.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::HTTP::OpenAPI.help
PWN::HTTP::OpenAPI.generate_spec(opts)
```

## Public methods

- `generate_spec`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/http/open_api.rb`

## Verification

`PWN::HTTP::OpenAPI.respond_to?(:generate_spec)` after the
module is loaded. Read the source for parameter names.
