---
name: pwn-comms-mailagent
description: Drive PWN::Comms::MailAgent from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Comms::MailAgent
  source: pwn/comms/mail_agent.rb
---

# PWN::Comms::MailAgent

This plugin is used for sending email from multiple mail agents such as corporate mail, yahoo, hotmail/live, and mail relays (spoofing). Supports sending multiple file attachments and works pretty well.

## When to use

Call `PWN::Comms::MailAgent` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/comms/mail_agent.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Comms::MailAgent.help
PWN::Comms::MailAgent.options=(opts)
```

## Public methods

- `options=`
- `options`
- `override_options=`
- `override_options`
- `subject_prefix`
- `append_inputs`
- `mail`
- `permissable_options`
- `default_delivery_method`
- `standard_options`
- `non_standard_options`
- `build_mail`
- `build_html_part`
- `build_text_part`
- `set_content_type`
- `add_attachments`
- `sendmail_binary`
- `office365`
- `gmail`
- `hotmail_n_live`
- `yahoo`
- `manual`
- `authors`
- `help`

## Source

`pwn/comms/mail_agent.rb`

## Verification

`PWN::Comms::MailAgent.respond_to?(:options=)` after the
module is loaded. Read the source for parameter names.
