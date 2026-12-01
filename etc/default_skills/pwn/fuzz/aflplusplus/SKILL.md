---
name: pwn-fuzz-aflplusplus
description: Drive PWN::Fuzz::AFLplusplus from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Fuzz::AFLplusplus
  source: pwn/fuzz/aflplusplus.rb
---

# PWN::Fuzz::AFLplusplus

AFL++ / libFuzzer campaign wrapper with corpus, dictionary, and RE triage handoff.

## When to use

Call `PWN::Fuzz::AFLplusplus` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/fuzz/aflplusplus.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Fuzz::AFLplusplus.help
PWN::Fuzz::AFLplusplus.required_bins(opts)
```

## Public methods

- `required_bins`
- `fuzz`
- `parse_stats`
- `dictionary_from_binary`
- `prepare_corpus`
- `campaign_command`
- `campaign`
- `crash_triage`
- `minimize`
- `authors`
- `help`

## Source

`pwn/fuzz/aflplusplus.rb`

## Verification

`PWN::Fuzz::AFLplusplus.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
