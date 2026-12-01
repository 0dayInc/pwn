---
name: pwn-scan-zaproxy
description: Drive PWN::Scan::Zaproxy from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Scan::Zaproxy
  source: pwn/scan/zaproxy.rb
---

# PWN::Scan::Zaproxy

This plugin converts images to readable text TODO: Convert all rest requests to POST instead of GET

## When to use

Call `PWN::Scan::Zaproxy` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/scan/zaproxy.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Scan::Zaproxy.help
PWN::Scan::Zaproxy.start(opts)
```

## Public methods

- `start`
- `import_openapi_to_sitemap`
- `get_sitemap`
- `add_to_scope`
- `requester`
- `spider`
- `inject_additional_http_headers`
- `active_scan`
- `get_alerts`
- `generate_scan_report`
- `breakpoint`
- `tamper`
- `stop`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/scan/zaproxy.rb`

## Verification

`PWN::Scan::Zaproxy.respond_to?(:start)` after the
module is loaded. Read the source for parameter names.
