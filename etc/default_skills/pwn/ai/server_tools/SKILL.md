---
name: pwn-ai-servertools
description: Drive PWN::AI::ServerTools from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::AI::ServerTools
  source: pwn/ai/server_tools.rb
---

# PWN::AI::ServerTools

Provider-hosted tools, separate from PWN::AI::Agent::Registry. Open WebUI is the only engine here with a user-installed tool workspace. Ask Jev is one of those tools. The other engines either run a fixed set of hosted tools on their own API, or they have no server-side tool surface.

## When to use

Call `PWN::AI::ServerTools` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/ai/server_tools.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::AI::ServerTools.help
PWN::AI::ServerTools.catalog(opts)
```

## Public methods

- `catalog`
- `list`
- `wire`
- `mixable?`
- `attach`
- `call`
- `authors`
- `help`

## Source

`pwn/ai/server_tools.rb`

## Verification

`PWN::AI::ServerTools.respond_to?(:catalog)` after the
module is loaded. Read the source for parameter names.
