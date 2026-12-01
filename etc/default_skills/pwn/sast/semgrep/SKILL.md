---
name: pwn-sast-semgrep
description: Drive PWN::SAST::Semgrep from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::SAST::Semgrep
  source: pwn/sast/semgrep.rb
---

# PWN::SAST::Semgrep

semgrep wrapper feeding SAST-shaped findings.

## When to use

Call `PWN::SAST::Semgrep` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/sast/semgrep.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::SAST::Semgrep.help
PWN::SAST::Semgrep.required_bins(opts)
```

## Public methods

- `required_bins`
- `scan`
- `authors`
- `help`

## Source

`pwn/sast/semgrep.rb`

## Verification

`PWN::SAST::Semgrep.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
