---
name: pwn-runtime-repl-vault
description: Drive PWN::Runtime::REPL::Vault from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Runtime::REPL::Vault
  source: pwn/runtime/repl/vault.rb
---

# PWN::Runtime::REPL::Vault

pwn-vault REPL mode.

## When to use

Call `PWN::Runtime::REPL::Vault` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/runtime/repl/vault.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Runtime::REPL::Vault.help
PWN::Runtime::REPL::Vault.add_commands(opts)
```

## Public methods

- `add_commands`
- `authors`
- `help`

## Source

`pwn/runtime/repl/vault.rb`

## Verification

`PWN::Runtime::REPL::Vault.respond_to?(:add_commands)` after the
module is loaded. Read the source for parameter names.
