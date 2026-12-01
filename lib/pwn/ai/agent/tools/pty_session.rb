# frozen_string_literal: true

require 'pwn/ai/agent/registry'

PWN::AI::Agent::Registry.register(
  name: 'pty_open',
  toolset: 'terminal',
  schema: {
    name: 'pty_open',
    description: 'Open a persistent PTY (gdb, r2, ssh, sh). Returns {id, pid}.',
    parameters: {
      type: 'object',
      properties: { cmd: { type: 'string' }, command: { type: 'string' }, name: { type: 'string' } },
      required: %w[cmd]
    }
  },
  handler: lambda { |args|
    PWN::RE::ProcessTube.spawn(cmd: args[:cmd] || args[:command] || args['cmd'], name: args[:name] || args['name'])
  }
)
PWN::AI::Agent::Registry.register(
  name: 'pty_send',
  toolset: 'terminal',
  schema: {
    name: 'pty_send',
    description: 'Write a line to a PTY opened by pty_open.',
    parameters: {
      type: 'object',
      properties: { id: { type: 'string' }, name: { type: 'string' }, line: { type: 'string' }, data: { type: 'string' } },
      required: %w[id]
    }
  },
  handler: lambda { |args|
    PWN::RE::ProcessTube.write_line(id: args[:id] || args[:name] || args['id'] || args['name'], line: args[:line] || args[:data] || args['line'])
  }
)
PWN::AI::Agent::Registry.register(
  name: 'pty_read',
  toolset: 'terminal',
  schema: {
    name: 'pty_read',
    description: 'Read a PTY until a string or one line.',
    parameters: {
      type: 'object',
      properties: { id: { type: 'string' }, until: { type: 'string' }, timeout: { type: 'integer' } },
      required: %w[id]
    }
  },
  handler: lambda { |args|
    id = args[:id] || args['id']
    if args[:until] || args['until']
      PWN::RE::ProcessTube.recvuntil(id: id, until: args[:until] || args['until'], timeout: args[:timeout])
    else
      PWN::RE::ProcessTube.recvline(id: id, timeout: args[:timeout])
    end
  }
)
PWN::AI::Agent::Registry.register(
  name: 'pty_close',
  toolset: 'terminal',
  schema: {
    name: 'pty_close',
    description: 'Close a PTY handle from pty_open.',
    parameters: {
      type: 'object',
      properties: { id: { type: 'string' } },
      required: %w[id]
    }
  },
  handler: lambda { |args|
    PWN::RE::ProcessTube.close(id: args[:id] || args['id'])
  }
)
PWN::AI::Agent::Registry.register(
  name: 'pty_session',
  toolset: 'terminal',
  schema: {
    name: 'pty_session',
    description: 'Interactive PTY: op spawn|expect|send|stream|close.',
    parameters: {
      type: 'object',
      properties: {
        op: { type: 'string' },
        session_id: { type: 'string' },
        id: { type: 'string' },
        cmd: { type: 'string' },
        command: { type: 'string' },
        pattern: { type: 'string' },
        until: { type: 'string' },
        timeout: { type: 'integer' },
        data: { type: 'string' },
        line: { type: 'string' },
        bytes: { type: 'string' },
        strip_ansi: { type: 'boolean' },
        offset: { type: 'integer' }
      },
      required: %w[op]
    }
  },
  handler: lambda { |args|
    op = (args[:op] || args['op']).to_s
    id = args[:id] || args[:session_id] || args['id'] || args['session_id']
    case op
    when 'spawn'
      PWN::RE::ProcessTube.spawn(cmd: args[:cmd] || args[:command] || args['cmd'])
    when 'expect'
      pat = args[:pattern] || args[:until] || args['pattern']
      pat = Regexp.new(pat) if args[:regex] == true || args['regex'] == true
      PWN::RE::ProcessTube.expect(id: id, pattern: pat, timeout: args[:timeout], strip_ansi: args[:strip_ansi] || args['strip_ansi'])
    when 'send'
      PWN::RE::ProcessTube.write_line(id: id, line: args[:data] || args[:line] || args['data'])
    when 'send_raw'
      PWN::RE::ProcessTube.send_raw(id: id, bytes: args[:bytes] || args[:data] || args['bytes'])
    when 'stream'
      PWN::RE::ProcessTube.stream(id: id, offset: args[:offset])
    when 'close'
      PWN::RE::ProcessTube.close(id: id)
    else
      { error: "unknown op #{op}" }
    end
  }
)
