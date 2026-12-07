---
name: pwn-ai-agent-providerhop
description: Drive PWN::AI::Agent::ProviderHop from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::AI::Agent::ProviderHop
  source: pwn/ai/agent/provider_hop.rb
---

# PWN::AI::Agent::ProviderHop

Outcomes of a provider hop that did not return a message. A transient blip (HTTP 5xx, gateway/stream timeout, a tool_use_id repair) is retried with a compacted history and a nudge until the attempt budget is spent. A 401/403 is different: the provider judged the whole payload, not the last tool result. The loop used to re-raise it, so one moderation refusal (x.ai delivers its safety refusal as HTTP 403 {"code":"permission-denied","error":"I'm sorry, I can't help with that request."}) ended the mission with a fixed sentence and no body. Refusals are classified with PWN::AI::HttpRetry.denial_kind; :policy, :edge and :access can change when the conversation shrinks (the same payload with its oldest tool batch spilled to artifacts is accepted), so those are retried with a harder compaction; :credentials, :quota and :plan cannot, so they propagate. When recoveries are spent the refusal becomes a harness decision that carries the provider's own (redacted) words.

## When to use

Call `PWN::AI::Agent::ProviderHop` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/ai/agent/provider_hop.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::AI::Agent::ProviderHop.help
PWN::AI::Agent::ProviderHop.transient?(opts)
```

## Public methods

- `transient?`
- `blip_final_text`
- `blip_notice`
- `refusal_kind`
- `refusal_recoverable?`
- `shrink_plan`
- `provider_said`
- `refusal_notice`
- `refusal_final_text`
- `recover_refusal!`
- `authors`
- `help`

## Source

`pwn/ai/agent/provider_hop.rb`

## Verification

`PWN::AI::Agent::ProviderHop.respond_to?(:transient?)` after the
module is loaded. Read the source for parameter names.
