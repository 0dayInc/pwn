# frozen_string_literal: true

require 'spec_helper'
require 'net/http'

describe PWN::AI::Providers::Ollama, 'operator authentication' do
  describe '.get_models authentication' do
    let(:engine) { {} }

    before { stub_const('PWN::Config::Env', { ai: { providers: { ollama: engine } } }) }

    it 'lists local models without credentials and sends only an explicitly configured proxy key' do
      allow(PWN::HTTP::TransparentBrowser).to receive(:open).and_return(browser: RestClient)
      calls = []
      allow(RestClient::Request).to receive(:execute) do |request|
        calls << [request[:method], request[:url], request[:headers][:authorization]]
        '{"models":[{"name":"fixture"}]}'
      end
      expect(described_class.get_models).to eq([{ name: 'fixture' }])
      engine.merge!(base_uri: 'https://ollama.example.test', key: 'fixture-key', oauth: false)
      expect(described_class.get_models).to eq([{ name: 'fixture' }])
      expect(calls).to eq([[:get, 'http://127.0.0.1:11434/api/tags', nil], [:get, 'https://ollama.example.test/api/tags', 'Bearer fixture-key']])
    end

    it 'rejects an OAuth grant rather than silently using an anonymous or key-backed connection' do
      expect(PWN::HTTP::TransparentBrowser).not_to receive(:open)
      [true, { enroll: true }, { bearer_token: 'fixture' }].each do |setting|
        engine.merge!(key: 'fixture-key', oauth: setting)
        expect { described_class.get_models }.to raise_error(ArgumentError, /Ollama.*OAuth.*local.*key/i)
      end
    end

    it 'uses the configured Ollama cloud key for GET /api/tags on the official HTTPS host' do
      engine.merge!(base_uri: 'https://ollama.com', key: 'fixture-cloud-key')
      expect(PWN::Auth::Prompt).not_to receive(:mask_password)
      allow_any_instance_of(Net::HTTP).to receive(:connect)
      expect_any_instance_of(Net::HTTP).to receive(:request).once do |http, req, *, &block|
        expect([http.address, http.port, http.use_ssl?, http.verify_mode]).to eq(['ollama.com', 443, true, OpenSSL::SSL::VERIFY_PEER])
        expect([req.method, req.path, req['Authorization']]).to eq(['GET', '/api/tags', 'Bearer fixture-cloud-key'])
        body = '{"models":[{"name":"fixture-cloud"}]}'
        io = Net::BufferedIO.new(StringIO.new("HTTP/1.1 200 OK\r\nContent-Length: #{body.bytesize}\r\n\r\n#{body}"))
        Net::HTTPResponse.read_new(io).tap { |response| response.reading_body(io, true) { block&.call(response) } }
      end

      expect(described_class.get_models).to contain_exactly(name: 'fixture-cloud')
    end
  end
end

describe PWN::AI::Providers::Ollama do
  [false, true].each do |quiet|
    it "raises an actionable exhausted 429 instead of parsing error text (quiet=#{quiet})" do
      stub_const('PWN::Config::Env', { ai: { providers: { ollama: { model: 'fixture', base_uri: 'http://example.test' } } } })
      allow(PWN::HTTP::TransparentBrowser).to receive(:open).and_return(browser: RestClient)
      response = instance_double(RestClient::Response, code: 429, body: 'rate limit exceeded', to_s: 'rate limit exceeded', headers: { retry_after: '2' })
      allow(RestClient::Request).to receive(:execute).and_raise(RestClient::TooManyRequests.new(response))
      allow(described_class).to receive(:sleep)
      allow(described_class).to receive(:rand).and_return(0.5)
      allow(PWN::AI::HttpRetry).to receive(:report_event)
      described_class.instance_variable_set(:@strict_system_cache, nil)
      expect do
        described_class.chat_with_tools(messages: [{ role: 'user', content: 'hello' }], quiet: quiet)
      end.to raise_error(RuntimeError, /Ollama.*429.*rate limit exceeded/)
      expect(RestClient::Request).to have_received(:execute).exactly(6).times
      expect(described_class).to have_received(:sleep).with(2.5).exactly(4).times
    end
  end

  it 'should display information for authors' do
    authors_response = PWN::AI::Providers::Ollama
    expect(authors_response).to respond_to :authors
  end

  it 'should display information for existing help method' do
    help_response = PWN::AI::Providers::Ollama
    expect(help_response).to respond_to :help
  end

  it 'omits format:json when tools present unless engine[:format] set (0.2)' do
    engine = { model: 'test', num_ctx: 2048, keep_alive: '1m', temp: 0.1, tool_temp: 0.1 }
    allow(PWN::Config::Env).to receive(:[]).and_call_original
    allow(PWN::Config::Env).to receive(:[]).with(:ai).and_return({ providers: { ollama: engine }, active: 'ollama' })
    captured = nil
    allow(described_class).to receive(:ollama_rest_call) do |**kwargs|
      captured = kwargs[:http_body]
      '{"message":{"role":"assistant","content":"ok","tool_calls":[]}}'
    end
    described_class.chat_with_tools(
      messages: [{ role: 'user', content: 'hi' }],
      tools: [{ type: 'function', function: { name: 'shell', parameters: { type: 'object', properties: {} } } }],
      model: 'test'
    )
    expect(captured).to be_a(Hash)
    expect(captured[:tools]).not_to be_nil
    expect(captured.key?(:format)).to be false
  end

  it 'requests stream: true from chat_with_tools and chat' do
    engine = {
      model: 'test',
      num_ctx: 2048,
      keep_alive: '1m',
      temp: 0.1,
      tool_temp: 0.1,
      system_role_content: 'sys'
    }
    allow(PWN::Config::Env).to receive(:[]).and_call_original
    allow(PWN::Config::Env).to receive(:[]).with(:ai).and_return({ providers: { ollama: engine }, active: 'ollama' })

    captured = nil
    allow(described_class).to receive(:ollama_rest_call) do |**kwargs|
      captured = kwargs[:http_body]
      '{"message":{"role":"assistant","content":"ok","tool_calls":[]},"done":true}'
    end
    described_class.chat_with_tools(
      messages: [{ role: 'user', content: 'hi' }],
      model: 'test'
    )
    expect(captured[:stream]).to be true
    expect(captured.dig(:options, :num_predict)).to eq(4096)
    expect(captured.dig(:options, :num_ctx)).to eq(2048)

    captured_chat = nil
    allow(described_class).to receive(:ollama_rest_call) do |**kwargs|
      captured_chat = kwargs[:http_body]
      '{"choices":[{"message":{"role":"assistant","content":"hi"}}]}'
    end
    described_class.chat(request: 'hello', model: 'test')
    expect(captured_chat[:stream]).to be true
  end

  it 'posts #chat to native api/chat instead of the OpenAI-compat v1 shim' do
    engine = {
      model: 'test',
      num_ctx: 2048,
      keep_alive: '1m',
      temp: 0.1,
      system_role_content: 'sys'
    }
    allow(PWN::Config::Env).to receive(:[]).and_call_original
    allow(PWN::Config::Env).to receive(:[]).with(:ai).and_return({ providers: { ollama: engine }, active: 'ollama' })

    captured = nil
    allow(described_class).to receive(:ollama_rest_call) do |**kwargs|
      captured = kwargs
      '{"message":{"role":"assistant","content":"hi"},"done":true}'
    end
    described_class.chat(request: 'hello', model: 'test')
    expect(captured[:rest_call]).to eq('api/chat')
    expect(captured[:rest_call]).not_to include('v1/')
  end

  it 'assembles native /api/chat NDJSON stream into a single message' do
    body = [
      { model: 'm', message: { role: 'assistant', content: 'Hel' }, done: false }.to_json,
      { model: 'm', message: { role: 'assistant', content: 'lo!' }, done: false }.to_json,
      {
        model: 'm',
        message: { role: 'assistant', content: '' },
        done: true,
        done_reason: 'stop',
        eval_count: 2
      }.to_json
    ].join("\n")

    out = described_class.send(
      :assemble_ollama_stream,
      body: body,
      rest_call: 'ollama/api/chat'
    )
    parsed = JSON.parse(out, symbolize_names: true)
    expect(parsed.dig(:message, :content)).to eq('Hello!')
    expect(parsed[:done]).to be true
    expect(parsed[:eval_count]).to eq(2)
  end

  it 'assembles native tool_calls across NDJSON chunks' do
    body = [
      {
        message: {
          role: 'assistant',
          content: '',
          tool_calls: [{ function: { name: 'shell', arguments: { command: 'id' } } }]
        },
        done: false
      }.to_json,
      {
        message: { role: 'assistant', content: '' },
        done: true,
        done_reason: 'stop'
      }.to_json
    ].join("\n")

    out = described_class.send(
      :assemble_ollama_stream,
      body: body,
      rest_call: 'ollama/api/chat'
    )
    parsed = JSON.parse(out, symbolize_names: true)
    tc = parsed.dig(:message, :tool_calls, 0)
    expect(tc.dig(:function, :name)).to eq('shell')
    expect(tc.dig(:function, :arguments, :command)).to eq('id')
  end

  it 'assembles OpenAI-compat SSE stream into chat.completion shape' do
    chunks = [
      { id: 'x', model: 'm', choices: [{ delta: { role: 'assistant', content: 'Hi' } }] },
      { choices: [{ delta: { content: ' there' } }] },
      { choices: [{ delta: {}, finish_reason: 'stop' }], usage: { total_tokens: 3 } }
    ]
    sse_lines = chunks.map { |c| "data: #{JSON.generate(c)}" }
    sse_lines << 'data: [DONE]'
    body = "#{sse_lines.join("\n\n")}\n\n"

    out = described_class.send(
      :assemble_ollama_stream,
      body: body,
      rest_call: 'ollama/v1/chat/completions'
    )
    parsed = JSON.parse(out, symbolize_names: true)
    expect(parsed[:object]).to eq('chat.completion')
    expect(parsed.dig(:choices, 0, :message, :content)).to eq('Hi there')
    expect(parsed.dig(:choices, 0, :finish_reason)).to eq('stop')
    expect(parsed.dig(:usage, :total_tokens)).to eq(3)
  end

  it 'assembles OpenAI-compat streamed tool_calls by index' do
    chunks = [
      {
        choices: [{
          delta: {
            role: 'assistant',
            tool_calls: [{
              index: 0,
              id: 'call_1',
              type: 'function',
              function: { name: 'shell', arguments: '' }
            }]
          }
        }]
      },
      {
        choices: [{
          delta: {
            tool_calls: [{ index: 0, function: { arguments: '{"c' } }]
          }
        }]
      },
      {
        choices: [{
          delta: {
            tool_calls: [{ index: 0, function: { arguments: 'md":"id"}' } }]
          },
          finish_reason: 'tool_calls'
        }]
      }
    ]
    sse_lines = chunks.map { |c| "data: #{JSON.generate(c)}" }
    sse_lines << 'data: [DONE]'
    body = "#{sse_lines.join("\n\n")}\n\n"

    out = described_class.send(
      :assemble_ollama_stream,
      body: body,
      rest_call: 'ollama/v1/chat/completions'
    )
    parsed = JSON.parse(out, symbolize_names: true)
    tc = parsed.dig(:choices, 0, :message, :tool_calls, 0)
    expect(tc[:id]).to eq('call_1')
    expect(tc.dig(:function, :name)).to eq('shell')
    expect(tc.dig(:function, :arguments)).to eq('{"cmd":"id"}')
  end

  it 'promotes thinking to content when native stream has empty content and no tool_calls' do
    body = [
      {
        message: { role: 'assistant', content: '', thinking: 'Reasoning... Final Answer: Hello there' },
        done: false
      }.to_json,
      {
        message: { role: 'assistant', content: '', thinking: '' },
        done: true,
        done_reason: 'stop'
      }.to_json
    ].join("\n")

    out = described_class.send(
      :assemble_ollama_stream,
      body: body,
      rest_call: 'ollama/api/chat'
    )
    parsed = JSON.parse(out, symbolize_names: true)
    expect(parsed.dig(:message, :content)).to eq('Hello there')
    expect(parsed.dig(:message, :thinking)).to include('Reasoning')
  end

  it 'does not promote thinking when tool_calls are present' do
    body = [
      {
        message: {
          role: 'assistant',
          content: '',
          thinking: 'I will call shell',
          tool_calls: [{ function: { name: 'shell', arguments: { command: 'id' } } }]
        },
        done: true,
        done_reason: 'stop'
      }.to_json
    ].join("\n")

    out = described_class.send(
      :assemble_ollama_stream,
      body: body,
      rest_call: 'ollama/api/chat'
    )
    parsed = JSON.parse(out, symbolize_names: true)
    expect(parsed.dig(:message, :content)).to eq('')
    expect(parsed.dig(:message, :tool_calls, 0, :function, :name)).to eq('shell')
  end

  it 'raises a clear error on non-2xx stream instead of NoMethodError/nil' do
    engine = { model: 'test', base_uri: 'http://127.0.0.1:9', key: 'k', num_ctx: 2048, keep_alive: '1m', temp: 0.1 }
    allow(PWN::Config::Env).to receive(:[]).and_call_original
    allow(PWN::Config::Env).to receive(:[]).with(:ai).and_return({ providers: { ollama: engine }, active: 'ollama' })

    # Simulate the stream path's error object without needing a live HTTP stack:
    # ollama_rest_call must raise (not return nil) so chat_with_tools cannot
    # collapse into a silent empty agent reply.
    allow(described_class).to receive(:ollama_rest_call).and_return(nil)

    expect do
      described_class.chat_with_tools(
        messages: [{ role: 'user', content: 'hi' }],
        model: 'missing',
        tools: []
      )
    end.to raise_error(RuntimeError, /empty response|ERROR/)
  end

  it 'rejects empty stream payloads instead of inventing a terminal message' do
    expect do
      described_class.send(:assemble_ollama_stream, body: '', rest_call: 'ollama/api/chat')
    end.to raise_error(RuntimeError, /incomplete stream.*no payloads/)
  end

  it 'normalizes string function.arguments into objects before ollama_rest_call' do
    engine = { model: 'test', num_ctx: 2048, keep_alive: '1m', temp: 0.1, tool_temp: 0.1 }
    allow(PWN::Config::Env).to receive(:[]).and_call_original
    allow(PWN::Config::Env).to receive(:[]).with(:ai).and_return({ providers: { ollama: engine }, active: 'ollama' })
    captured = nil
    allow(described_class).to receive(:ollama_rest_call) do |**kwargs|
      captured = kwargs[:http_body]
      '{"message":{"role":"assistant","content":"ok","tool_calls":[]},"done":true}'
    end
    described_class.chat_with_tools(
      messages: [
        { role: 'user', content: 'run id' },
        {
          role: 'assistant',
          content: nil,
          tool_calls: [
            {
              id: 'call_str1',
              type: 'function',
              function: { name: 'shell', arguments: '{"command":"id"}' }
            }
          ]
        },
        { role: 'tool', tool_call_id: 'call_str1', name: 'shell', content: 'uid=1000' },
        { role: 'user', content: 'thanks' }
      ],
      tools: [{ type: 'function', function: { name: 'shell', parameters: { type: 'object', properties: {} } } }],
      model: 'test'
    )
    asst = captured[:messages].find { |m| m[:role] == 'assistant' }
    expect(asst[:content]).to eq('')
    args = asst.dig(:tool_calls, 0, :function, :arguments)
    expect(args).to be_a(Hash)
    expect(args[:command] || args['command']).to eq('id')
  end

  it 'does not expose get_plan_usage' do
    expect(described_class).not_to respond_to(:get_plan_usage)
  end
end

describe PWN::AI::Providers::Ollama, 'binary stream display recovery' do
  it 'previews complete UTF-8 SSE without returning a provider response or changing the wire bytes' do
    event = JSON.generate(choices: [{ delta: { role: 'assistant', content: 'Café', reasoning_content: 'not for display' } }])
    wire = "\uFEFFdata: #{event}\r\n\r\ndata: [DONE]\r\n\r\n".b.freeze
    previews = []
    previous = Thread.current[:pwn_stream_preview]
    Thread.current[:pwn_stream_preview] = ->(*args) { previews << args }
    expect { described_class.send(:assemble_ollama_stream, body: wire, rest_call: 'v1/chat/completions') }.to raise_error(RuntimeError, /Ollama.*display-only/)
    expect(previews).to eq([['Ollama', 'Café', false]])
    expect(wire.encoding).to eq(Encoding::BINARY)
  ensure
    Thread.current[:pwn_stream_preview] = previous
  end

  it 'rejects invalid bytes, incomplete native frames and provider errors before showing any text' do
    wire = JSON.generate(message: { role: 'assistant', content: 'Café' }, done: false).b
    parse = ->(body) { described_class.send(:assemble_ollama_stream, body: body, rest_call: 'api/chat') }
    previous = Thread.current[:pwn_stream_preview]
    Thread.current[:pwn_stream_preview] = ->(*) { raise 'Unexpected preview' }
    expect { parse.call(wire + "\xFF".b) }.to raise_error(RuntimeError, /Ollama.*invalid UTF-8/)
    expect { parse.call(wire) }.to raise_error(RuntimeError, /incomplete native stream/)
    expect { parse.call("#{wire}\n{\"error\":\"private detail\"}".b) }.to raise_error(RuntimeError, 'ERROR: Ollama stream error for api/chat')
  ensure
    Thread.current[:pwn_stream_preview] = previous
  end
end
