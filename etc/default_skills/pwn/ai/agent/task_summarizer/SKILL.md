---
name: pwn-ai-agent-tasksummarizer
description: Drive PWN::AI::Agent::TaskSummarizer from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::AI::Agent::TaskSummarizer
  source: pwn/ai/agent/task_summarizer.rb
---

# PWN::AI::Agent::TaskSummarizer

Plan state for a pwn-ai request: the operator's own numbered steps, the LLM/plan_first outline the Policy scores against, and the Goal row shown once when the request is submitted. The per-batch TASK rows are NOT built here. They are rendered by PWN::AI::Agent::Progress.task_line from the host-owned ledger (what is written, recorded, probed, redirected) so the operator and the model read the same facts. Nothing in this module advances a plan index from tool counts or words in a tool result — that was the decoupling that showed "write the report" for 300 tool calls. REPL on_tool contract (repl.rb): on_tool.call('task', full_summary_text, '') # result MUST be empty # → [ ts → pwn-ai → task ] <full summary, no truncation> on_tool.call('shell', args, result) # real tool

## When to use

Call `PWN::AI::Agent::TaskSummarizer` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/ai/agent/task_summarizer.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::AI::Agent::TaskSummarizer.help
PWN::AI::Agent::TaskSummarizer.enabled?(opts)
```

## Public methods

- `enabled?`
- `llm_plan_enabled?`
- `fresh`
- `needs_task_breakdown?`
- `plan`
- `format_plan`
- `emit_plan!`
- `chat_for_plan`
- `parse_llm_tasks`
- `active_task`
- `unfinished_tasks`
- `plan_open?`
- `relevance_query`
- `canonical_request`
- `tool_jargon_task?`
- `parse_outline_tasks`
- `unify_plan!`
- `record!`
- `authors`
- `help`

## Source

`pwn/ai/agent/task_summarizer.rb`

## Verification

`PWN::AI::Agent::TaskSummarizer.respond_to?(:enabled?)` after the
module is loaded. Read the source for parameter names.
