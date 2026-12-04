---
name: pwn-triage-findings
description: Drive PWN::Triage::Findings from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Triage::Findings
  source: pwn/triage/findings.rb
---

# PWN::Triage::Findings

Persistent finding rows for pwn-ai (title, severity, host, evidence, PoC).

## When to use

Call `PWN::Triage::Findings` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/triage/findings.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Triage::Findings.help
PWN::Triage::Findings.required_bins(opts)
```

## Public methods

- `required_bins`
- `contract_gaps`
- `draft_save`
- `draft_load`
- `draft_delete`
- `drafts`
- `record_structured`
- `record`
- `evidence_verify`
- `report`
- `query`
- `chain`
- `link`
- `chain_score`
- `verify`
- `retest`
- `chain_impact`
- `issue_work_gaps`
- `render`
- `authors`
- `help`

## Source

`pwn/triage/findings.rb`

## Verification

`PWN::Triage::Findings.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
