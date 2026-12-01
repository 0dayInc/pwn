---
name: pwn-runtime-jobs
description: Drive PWN::Runtime::Jobs from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Runtime::Jobs
  source: pwn/runtime/jobs.rb
---

# PWN::Runtime::Jobs

Background jobs that survive a pwn-ai turn (scans, fuzz campaigns).

## When to use

Call `PWN::Runtime::Jobs` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/runtime/jobs.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Runtime::Jobs.help
PWN::Runtime::Jobs.required_bins(opts)
```

## Public methods

- `required_bins`
- `start`
- `run`
- `job_run`
- `job_status`
- `job_tail`
- `job_kill`
- `watch`
- `status`
- `tail`
- `result`
- `harvest`
- `list`
- `stop`
- `graph`
- `authors`
- `supervise`
- `help`

## Source

`pwn/runtime/jobs.rb`

## Verification

`PWN::Runtime::Jobs.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
