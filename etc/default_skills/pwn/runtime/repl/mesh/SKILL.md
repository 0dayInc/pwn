---
name: pwn-runtime-repl-mesh
description: Drive PWN::Runtime::REPL::Mesh from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Runtime::REPL::Mesh
  source: pwn/runtime/repl/mesh.rb
---

# PWN::Runtime::REPL::Mesh

pwn-mesh REPL mode.

## When to use

Call `PWN::Runtime::REPL::Mesh` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/runtime/repl/mesh.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Runtime::REPL::Mesh.help
PWN::Runtime::REPL::Mesh.add_commands(opts)
```

## Public methods

- `add_commands`
- `authors`
- `theme`
- `tone`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/runtime/repl/mesh.rb`

## Verification

`PWN::Runtime::REPL::Mesh.respond_to?(:add_commands)` after the
module is loaded. Read the source for parameter names.
