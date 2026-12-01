---
name: pwn-scan-nuclei
description: Drive PWN::Scan::Nuclei from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Scan::Nuclei
  source: pwn/scan/nuclei.rb
---

# PWN::Scan::Nuclei

nuclei wrapper: template/severity, JSONL findings into the findings store.

## When to use

Call `PWN::Scan::Nuclei` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/scan/nuclei.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Scan::Nuclei.help
PWN::Scan::Nuclei.required_bins(opts)
```

## Public methods

- `required_bins`
- `select_templates`
- `scan`
- `to_findings`
- `to_defectdojo`
- `authors`
- `help`

## Source

`pwn/scan/nuclei.rb`

## Verification

`PWN::Scan::Nuclei.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
