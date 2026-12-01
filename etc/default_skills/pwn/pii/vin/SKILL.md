---
name: pwn-pii-vin
description: Drive PWN::PII::VIN from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::PII::VIN
  source: pwn/pii/vin.rb
---

# PWN::PII::VIN

This plugin provides useful VIN generation and decoding capabilities using the NHTSA vPIC API

## When to use

Call `PWN::PII::VIN` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/pii/vin.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::PII::VIN.help
PWN::PII::VIN.get_all_manufacturers(opts)
```

## Public methods

- `get_all_manufacturers`
- `get_all_makes`
- `get_wmis_for_manufacturer`
- `decode_wmi`
- `decode_vin`
- `get_models_for_make`
- `get_models_for_make_year`
- `get_vehicle_types_for_make`
- `get_manufacturer_details`
- `generate_vin`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/pii/vin.rb`

## Verification

`PWN::PII::VIN.respond_to?(:get_all_manufacturers)` after the
module is loaded. Read the source for parameter names.
