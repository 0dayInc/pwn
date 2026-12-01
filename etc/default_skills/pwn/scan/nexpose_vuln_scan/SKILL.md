---
name: pwn-scan-nexposevulnscan
description: Drive PWN::Scan::NexposeVulnScan from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Scan::NexposeVulnScan
  source: pwn/scan/nexpose_vuln_scan.rb
---

# PWN::Scan::NexposeVulnScan

This plugin is used for interacting w/ Nexpose using the Nexpose API.

## When to use

Call `PWN::Scan::NexposeVulnScan` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/scan/nexpose_vuln_scan.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Scan::NexposeVulnScan.help
PWN::Scan::NexposeVulnScan.login(opts)
```

## Public methods

- `login`
- `list_all_individual_site_assets`
- `update_site_assets`
- `delete_site_assets_older_than`
- `scan_site_by_name`
- `generate_report_via_existing_config`
- `download_recurring_report`
- `logout`
- `authors`
- `help`

## Source

`pwn/scan/nexpose_vuln_scan.rb`

## Verification

`PWN::Scan::NexposeVulnScan.respond_to?(:login)` after the
module is loaded. Read the source for parameter names.
