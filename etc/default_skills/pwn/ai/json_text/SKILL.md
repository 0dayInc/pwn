---
name: pwn-ai-jsontext
description: Drive PWN::AI::JSONText from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::AI::JSONText
  source: pwn/ai/json_text.rb
---

# PWN::AI::JSONText

Retag or scrub strings before the JSON generator sees them.

## When to use

Call `PWN::AI::JSONText` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/ai/json_text.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::AI::JSONText.help
PWN::AI::JSONText.prepare(opts)
```

## Public methods

- `prepare`
- `authors`
- `help`

## Source

`pwn/ai/json_text.rb`

## Verification

`PWN::AI::JSONText.respond_to?(:prepare)` after the
module is loaded. Read the source for parameter names.
