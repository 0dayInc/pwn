---
name: pwn-engagement-memory
description: Drive PWN::Engagement::Memory from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Engagement::Memory
  source: pwn/engagement/memory.rb
---

# PWN::Engagement::Memory

Request-local context accounting and pinned engagement evidence.

## When to use

Call `PWN::Engagement::Memory` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/engagement/memory.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Engagement::Memory.help
PWN::Engagement::Memory.help(opts)
```

## Public methods

- `authors`
- `help`

## Source

`pwn/engagement/memory.rb`

## Verification

`PWN::Engagement::Memory.respond_to?(:authors)` after the
module is loaded. Read the source for parameter names.
