---
name: pwn-comms-slackclient
description: Drive PWN::Comms::SlackClient from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Comms::SlackClient
  source: pwn/comms/slack_client.rb
---

# PWN::Comms::SlackClient

This plugin is used for interacting w/ Slack over the Web API.

## When to use

Call `PWN::Comms::SlackClient` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/comms/slack_client.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Comms::SlackClient.help
PWN::Comms::SlackClient.login(opts)
```

## Public methods

- `login`
- `post_message`
- `logout`
- `authors`
- `help`

## Source

`pwn/comms/slack_client.rb`

## Verification

`PWN::Comms::SlackClient.respond_to?(:login)` after the
module is loaded. Read the source for parameter names.
