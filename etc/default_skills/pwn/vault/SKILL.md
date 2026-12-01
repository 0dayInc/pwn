---
name: pwn-vault
description: Drive PWN::Vault from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Vault
  source: pwn/vault.rb
---

# PWN::Vault

Used to encrypt/decrypt configuration files leveraging AES256

## When to use

Call `PWN::Vault` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/vault.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Vault.help
PWN::Vault.seal_credentials(opts)
```

## Public methods

- `seal_credentials`
- `open_credentials`
- `encrypt_data`
- `decrypt_data`
- `hardware_encrypted?`
- `access_options`
- `update`
- `refresh_encryption_secrets`
- `create`
- `decrypt`
- `dump`
- `edit`
- `encrypt`
- `file_encrypted?`
- `store`
- `fetch`
- `query`
- `offer`
- `ingest`
- `expand`
- `redact`
- `authors`
- `help`

## Source

`pwn/vault.rb`

## Verification

`PWN::Vault.respond_to?(:seal_credentials)` after the
module is loaded. Read the source for parameter names.
