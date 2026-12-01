---
name: pwn-ai-providers
description: List the model providers available in PWN.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: false
  preserve: true
  module: PWN::AI::Providers
  source: pwn/ai/providers.rb
---

# PWN::AI::Providers

Use `PWN::AI::Providers.help` in the PWN Ruby console to list the available
provider modules. Listing them does not contact a provider or require sign-in.

For example, `PWN::AI::Providers::Grok.help` describes the Grok client.
The namespace changes Ruby names, not configuration: the engine is still
`grok` in `ai.active` and its settings still live under `ai.grok`.
