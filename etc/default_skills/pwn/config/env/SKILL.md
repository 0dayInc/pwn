---
name: pwn-config-env
description: Drive PWN::Config::Env from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Config::Env
  source: pwn/config/env.rb
---

# PWN::Config::Env

Loaded operator settings. Hash access stays on this module so existing PWN::Config::Env[:ai] and .dig calls keep working. The redacted copy is the nested constant PWN::Config::Env::Redacted. Do not remove_const this module or const_set a Hash over it.

## When to use

Call `PWN::Config::Env` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/config/env.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Config::Env.help
PWN::Config::Env.install(opts)
```

## Public methods

- `install`
- `install_redacted`
- `to_h`
- `authors`
- `help`
- `[]`
- `[]=`
- `delete`
- `dig`
- `is_a?`
- `kind_of?`
- `merge`
- `method_missing`
- `replace`
- `respond_to?`

## Source

`pwn/config/env.rb`

## Verification

`PWN::Config::Env.respond_to?(:install)` after the
module is loaded. Read the source for parameter names.
