---
name: pwn-http-mitmproxy
description: Drive PWN::HTTP::MitmProxy from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::HTTP::MitmProxy
  source: pwn/http/mitm_proxy.rb
---

# PWN::HTTP::MitmProxy

Native HTTP interception and opaque CONNECT tunnelling. CONNECT traffic is not decrypted: HAR explicitly marks the tunnel as metadata-only.

## When to use

Call `PWN::HTTP::MitmProxy` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/http/mitm_proxy.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::HTTP::MitmProxy.help
PWN::HTTP::MitmProxy.start(opts)
```

## Public methods

- `start`
- `stop`
- `entries`
- `rules`
- `http_replay`
- `exchange`
- `replay`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/http/mitm_proxy.rb`

## Verification

`PWN::HTTP::MitmProxy.respond_to?(:start)` after the
module is loaded. Read the source for parameter names.
