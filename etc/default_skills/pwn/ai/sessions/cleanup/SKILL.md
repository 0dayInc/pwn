---
name: pwn-ai-sessions-cleanup
description: Drive PWN::AI::Sessions::Cleanup from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::AI::Sessions::Cleanup
  source: pwn/ai/sessions/cleanup.rb
---

# PWN::AI::Sessions::Cleanup

Provenance-based session cleanup, shared by seeded cron payloads.

## When to use

Call `PWN::AI::Sessions::Cleanup` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/ai/sessions/cleanup.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::AI::Sessions::Cleanup.help
PWN::AI::Sessions::Cleanup.install(opts)
```

## Public methods

- `install`
- `request_background`
- `background_request`
- `policy`
- `status`
- `expire_legacy`
- `legacy_manifest`
- `legacy_identity`
- `legacy_candidates`
- `legacy_recovery_candidates`
- `legacy_cache_candidates`
- `legacy_references`
- `legacy_open_files`
- `register_disposable`
- `record_disposable`
- `cache`
- `temporary`
- `append_log`
- `disposable_directory`
- `private_directory`
- `exact_bytes`
- `admitted_bytes`
- `disposable_reason`
- `clean_disposables`
- `prune_quarantine`
- `legacy_backups`
- `verified_backup?`
- `prune_legacy_backups`
- `compact_backup`
- `recovery_status`
- `recover`
- `recover_dependencies`
- `restore_copy`
- `recover_sessions`
- `recover_continuation`
- `with_continuation_lock`
- `retire_continuation`
- `classify`
- `legacy_owners`
- `pwn_launcher?`
- `tracked_owner?`
- `pins_known?`
- `referenced_session_ids`
- `snapshot`
- `publish`
- `recover_atomic_temps`
- `backup`
- `invalid_dependencies`
- `remediable?`
- `cleanup_state`
- `with_dependency_lock`
- `remove_invalid_dependencies`
- `stopping?`
- `maintenance_incomplete?`
- `coordinate`
- `maintain`
- `admit?`
- `reorganize`
- `summary`
- `run`
- `sweep`
- `cli`
- `authors`
- `help`

## Source

`pwn/ai/sessions/cleanup.rb`

## Verification

`PWN::AI::Sessions::Cleanup.respond_to?(:install)` after the
module is loaded. Read the source for parameter names.
