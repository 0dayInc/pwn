---
name: pwn-runtime-artifactregistry
description: Drive PWN::Runtime::ArtifactRegistry from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Runtime::ArtifactRegistry
  source: pwn/runtime/artifact_registry.rb
---

# PWN::Runtime::ArtifactRegistry

~/.pwn/artifacts/<session>/ loot index for session_recall.

## When to use

Call `PWN::Runtime::ArtifactRegistry` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/runtime/artifact_registry.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Runtime::ArtifactRegistry.help
PWN::Runtime::ArtifactRegistry.required_bins(opts)
```

## Public methods

- `required_bins`
- `spill`
- `register`
- `list`
- `get`
- `read_page`
- `grep`
- `resolve`
- `put`
- `authors`
- `help`

## Source

`pwn/runtime/artifact_registry.rb`

## Verification

`PWN::Runtime::ArtifactRegistry.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
