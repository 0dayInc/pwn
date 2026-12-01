---
name: pwn-http-spider
description: Drive PWN::HTTP::Spider from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::HTTP::Spider
  source: pwn/http/spider.rb
---

# PWN::HTTP::Spider

This plugin supports Pastebin actions.

## When to use

Call `PWN::HTTP::Spider` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/http/spider.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::HTTP::Spider.help
PWN::HTTP::Spider.crawl(opts)
```

## Public methods

- `crawl`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/http/spider.rb`

## Verification

`PWN::HTTP::Spider.respond_to?(:crawl)` after the
module is loaded. Read the source for parameter names.
