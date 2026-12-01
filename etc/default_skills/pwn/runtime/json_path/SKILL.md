---
name: pwn-runtime-jsonpath
description: Drive PWN::Runtime::JSONPath from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Runtime::JSONPath
  source: pwn/runtime/json_path.rb
---

# PWN::Runtime::JSONPath

This plugin is for leveraging XPath-like searching capabilities for JSON data structures

## When to use

Call `PWN::Runtime::JSONPath` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/runtime/json_path.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Runtime::JSONPath.help
PWN::Runtime::JSONPath.search_key(opts)
```

## Public methods

- `search_key`
- `authors`
- `help`

## Source

`pwn/runtime/json_path.rb`

## Verification

`PWN::Runtime::JSONPath.respond_to?(:search_key)` after the
module is loaded. Read the source for parameter names.
