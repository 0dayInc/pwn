---
name: pwn-fuzz-corpus
description: Drive PWN::Fuzz::Corpus from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Fuzz::Corpus
  source: pwn/fuzz/corpus.rb
---

# PWN::Fuzz::Corpus

Named wordlist and payload corpora under ~/.pwn/corpora.

## When to use

Call `PWN::Fuzz::Corpus` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/fuzz/corpus.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Fuzz::Corpus.help
PWN::Fuzz::Corpus.get(opts)
```

## Public methods

- `get`
- `update`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/fuzz/corpus.rb`

## Verification

`PWN::Fuzz::Corpus.respond_to?(:get)` after the
module is loaded. Read the source for parameter names.
