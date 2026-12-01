---
name: pwn-isolate-detonate
description: Drive PWN::Isolate::Detonate from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Isolate::Detonate
  source: pwn/isolate/detonate.rb
---

# PWN::Isolate::Detonate

Isolated sample detonation. Refuses if podman/isolation is missing.

## When to use

Call `PWN::Isolate::Detonate` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/isolate/detonate.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Isolate::Detonate.help
PWN::Isolate::Detonate.detonate(opts)
```

## Public methods

- `detonate`
- `authors`
- `help`

## Source

`pwn/isolate/detonate.rb`

## Verification

`PWN::Isolate::Detonate.respond_to?(:detonate)` after the
module is loaded. Read the source for parameter names.
