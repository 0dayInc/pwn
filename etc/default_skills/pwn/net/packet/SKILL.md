---
name: pwn-net-packet
description: Drive PWN::Net::Packet from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::Net::Packet
  source: pwn/net/packet.rb
---

# PWN::Net::Packet

This plugin is used for interacting with PCAP files to map out and visualize in an automated fashion what comprises a infrastructure, network, and/or application

## When to use

Call `PWN::Net::Packet` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/net/packet.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::Net::Packet.help
PWN::Net::Packet.open_pcap_file(opts)
```

## Public methods

- `open_pcap_file`
- `construct_arp`
- `construct_eth`
- `construct_hsrp`
- `construct_icmp`
- `construct_icmpv6`
- `construct_ip`
- `construct_ipv6`
- `construct_tcp`
- `construct_udp`
- `send`
- `tcp_connect_scan`
- `cap_net_raw?`
- `capture`
- `health`
- `authors`
- `help`

## Source

`pwn/net/packet.rb`

## Verification

`PWN::Net::Packet.respond_to?(:open_pcap_file)` after the
module is loaded. Read the source for parameter names.
