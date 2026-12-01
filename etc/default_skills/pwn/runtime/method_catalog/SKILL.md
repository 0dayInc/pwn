---
name: pwn-runtime-methodcatalog
description: Drive PWN::Runtime::MethodCatalog from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Runtime::MethodCatalog
  source: pwn/runtime/method_catalog.rb
---

# PWN::Runtime::MethodCatalog

JSON-schema descriptors for public capability-module methods, generated from YARD / Supported Method Parameters docs. pwn_eval validates kwargs first.

## When to use

Call `PWN::Runtime::MethodCatalog` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/runtime/method_catalog.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Runtime::MethodCatalog.help
PWN::Runtime::MethodCatalog.required_bins(opts)
```

## Public methods

- `required_bins`
- `schema`
- `guard_eval`
- `descriptors`
- `authors`
- `help`

## Source

`pwn/runtime/method_catalog.rb`

## Verification

`PWN::Runtime::MethodCatalog.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
