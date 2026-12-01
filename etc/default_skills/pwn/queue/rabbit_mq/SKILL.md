---
name: pwn-queue-rabbitmq
description: Drive PWN::Queue::RabbitMQ from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Queue::RabbitMQ
  source: pwn/queue/rabbit_mq.rb
---

# PWN::Queue::RabbitMQ

This plugin is used to interact w/ RabbitMQ via ruby.

## When to use

Call `PWN::Queue::RabbitMQ` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/queue/rabbit_mq.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Queue::RabbitMQ.help
PWN::Queue::RabbitMQ.open(opts)
```

## Public methods

- `open`
- `close`
- `authors`
- `help`

## Source

`pwn/queue/rabbit_mq.rb`

## Verification

`PWN::Queue::RabbitMQ.respond_to?(:open)` after the
module is loaded. Read the source for parameter names.
