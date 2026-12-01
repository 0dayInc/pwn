---
name: pwn-sbom-k8s
description: Drive PWN::SBOM::K8s from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::SBOM::K8s
  source: pwn/sbom/k8s.rb
---

# PWN::SBOM::K8s

trivy / kube-hunter wrappers plus docker-socket preflight.

## When to use

Call `PWN::SBOM::K8s` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/sbom/k8s.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::SBOM::K8s.help
PWN::SBOM::K8s.required_bins(opts)
```

## Public methods

- `required_bins`
- `trivy`
- `kube_hunter`
- `docker_socket?`
- `authors`
- `help`

## Source

`pwn/sbom/k8s.rb`

## Verification

`PWN::SBOM::K8s.respond_to?(:required_bins)` after the
module is loaded. Read the source for parameter names.
