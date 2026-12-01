---
name: pwn-db-daomongo
description: Drive PWN::DB::DAOMongo from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::DB::DAOMongo
  source: pwn/db/dao_mongo.rb
---

# PWN::DB::DAOMongo

This plugin needs additional development, however, its intent is to be used as a data access object for interacting w/ MongoDB

## When to use

Call `PWN::DB::DAOMongo` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/db/dao_mongo.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::DB::DAOMongo.help
PWN::DB::DAOMongo.connect(opts)
```

## Public methods

- `connect`
- `disconnect`
- `authors`
- `help`

## Source

`pwn/db/dao_mongo.rb`

## Verification

`PWN::DB::DAOMongo.respond_to?(:connect)` after the
module is loaded. Read the source for parameter names.
