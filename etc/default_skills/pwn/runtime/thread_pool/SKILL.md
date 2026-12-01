---
name: pwn-runtime-threadpool
description: Drive PWN::Runtime::ThreadPool from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Runtime::ThreadPool
  source: pwn/runtime/thread_pool.rb
---

# PWN::Runtime::ThreadPool

This plugin makes the creation of a thread pool much simpler.

## When to use

Call `PWN::Runtime::ThreadPool` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/runtime/thread_pool.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Runtime::ThreadPool.help
PWN::Runtime::ThreadPool.fill(opts)
```

## Public methods

- `fill`
- `authors`
- `help`

## Source

`pwn/runtime/thread_pool.rb`

## Verification

`PWN::Runtime::ThreadPool.respond_to?(:fill)` after the
module is loaded. Read the source for parameter names.
