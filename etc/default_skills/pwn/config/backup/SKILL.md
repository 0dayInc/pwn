---
name: pwn-config-backup
description: Drive PWN::Config::Backup from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Config::Backup
  source: pwn/config/backup.rb
---

# PWN::Config::Backup

All first-party recovery copies share one serialized seven-generation store. Evidence artifacts are not recovery copies and must not enter this store.

## When to use

Call `PWN::Config::Backup` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/config/backup.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Config::Backup.help
PWN::Config::Backup.active?(opts)
```

## Public methods

- `active?`
- `transaction`
- `directory`
- `capture`
- `configure`
- `reconcile`
- `relocate_legacy`
- `authors`
- `help`

## Source

`pwn/config/backup.rb`

## Verification

`PWN::Config::Backup.respond_to?(:active?)` after the
module is loaded. Read the source for parameter names.
