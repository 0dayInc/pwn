---
name: pwn-comms-voice
description: Drive PWN::Comms::Voice from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Comms::Voice
  source: pwn/comms/voice.rb
---

# PWN::Comms::Voice

This plugin is used for converting Speech to Text, Text to Speech, and Realtime Voice Mutation

## When to use

Call `PWN::Comms::Voice` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/comms/voice.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Comms::Voice.help
PWN::Comms::Voice.mutate(opts)
```

## Public methods

- `mutate`
- `speech_to_text`
- `text_to_speech`
- `authors`
- `help`

## Source

`pwn/comms/voice.rb`

## Verification

`PWN::Comms::Voice.respond_to?(:mutate)` after the
module is loaded. Read the source for parameter names.
