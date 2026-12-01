---
name: pwn-ai-agent-tools-workspacetool
description: Drive PWN::Ai::Agent::Tools::WorkspaceTool from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Ai::Agent::Tools::WorkspaceTool
  source: pwn/ai/agent/tools/workspace_tool.rb
---

# PWN::Ai::Agent::Tools::WorkspaceTool

Public API for PWN::Ai::Agent::Tools::WorkspaceTool.

## When to use

Call `PWN::Ai::Agent::Tools::WorkspaceTool` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/ai/agent/tools/workspace_tool.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Ai::Agent::Tools::WorkspaceTool.help
PWN::Ai::Agent::Tools::WorkspaceTool.help(opts)
```

## Public methods

- _(no public class methods parsed)_

## Source

`pwn/ai/agent/tools/workspace_tool.rb`

## Verification

`PWN::Ai::Agent::Tools::WorkspaceTool.respond_to?(:help)` after the
module is loaded. Read the source for parameter names.
