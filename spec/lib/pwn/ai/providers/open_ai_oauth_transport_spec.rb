# frozen_string_literal: true

require 'spec_helper'

RSpec.describe PWN::AI::Providers::OpenAI do
  let(:engine) do
    {
      model: 'gpt-4o', base_uri: 'https://api.openai.com/v1', key: 'fake-api-key',
      oauth: { bearer_token: 'fake-oauth-token', account_id: 'fake-account' }
    }
  end
  let(:completed) do
    {
      id: 'resp_test', status: 'completed', usage: { input_tokens: 3, output_tokens: 2 },
      output: [{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'Hello' }] }]
    }
  end

  def event(type, fields = {})
    "event: #{type}\ndata: #{fields.merge(type: type).to_json}\n\n"
  end

  before do
    stub_const('PWN::Config::Env', { ai: { providers: { openai: engine } } })
    allow(PWN::HTTP::TransparentBrowser).to receive(:open).with(browser_type: :rest).and_return(browser: RestClient)
    allow(PWN::Log::TTYSpinner).to receive(:stop)
    allow(described_class).to receive(:obtain_oauth_bearer_token).and_raise('Unexpected enrollment')
    allow(described_class).to receive(:refresh_oauth_bearer_token).and_raise('Unexpected refresh')
    allow(RestClient::Request).to receive(:execute).and_raise('Unexpected HTTP request')
  end

  it 'raises exhausted subscription timeouts instead of returning a blank result' do
    allow(PWN::AI::HttpRetry).to receive(:max_attempts).and_return(1)
    allow(RestClient::Request).to receive(:execute).and_raise(RestClient::Exceptions::ReadTimeout)
    expect { described_class.chat(request: 'Hi', quiet: true) }.to raise_error(RestClient::Exceptions::ReadTimeout)
  end

  it 'rejects failed Responses events even in quiet mode' do
    allow(RestClient::Request).to receive(:execute).and_return(
      event('response.failed', response: { error: { message: 'Model unavailable' } })
    )
    expect { described_class.chat(request: 'Hi', quiet: true) }.to raise_error(RuntimeError, /Model unavailable/)
  end

  it 'routes subscription text chat to streaming Responses even for older model names' do
    expect(RestClient::Request).to receive(:execute) do |request|
      expect(request[:url]).to eq('https://chatgpt.com/backend-api/codex/responses')
      expect(request[:headers]).to include(authorization: 'Bearer fake-oauth-token', accept: 'text/event-stream')
      expect(request[:headers]['ChatGPT-Account-Id']).to eq('fake-account')
      body = JSON.parse(request[:payload], symbolize_names: true)
      expect(body).to include(model: 'gpt-4o', input: [{ role: 'user', content: 'Hi' }], instructions: '', store: false, stream: true)
      expect(body.keys & %i[messages temperature max_tokens max_completion_tokens max_output_tokens]).to be_empty
      event('response.completed', response: completed)
    end

    response = described_class.chat(request: 'Hi')
    expect(response[:choices].last[:content]).to eq('Hello')
    expect(response[:usage]).to eq(completed[:usage])
  end

  [
    ['error', { error: { message: 'Stream rejected' } }, /Stream rejected/],
    ['response.incomplete', { response: { incomplete_details: { reason: 'output limit' } } }, /output limit/],
    ['response.completed', { response: { status: 'failed', error: { message: 'Failed completion' } } }, /Failed completion/],
    ['response.completed', {}, /missing response/]
  ].each do |type, fields, message|
    it "rejects invalid terminal stream event #{type} #{fields}" do
      allow(RestClient::Request).to receive(:execute).and_return(event(type, fields))
      expect { described_class.chat(request: 'Hi', quiet: true) }.to raise_error(RuntimeError, message)
    end
  end

  it 'rejects streams ending without a completion rather than using partial text' do
    allow(RestClient::Request).to receive(:execute).and_return(
      "#{event('response.output_text.delta', delta: 'Partial')}data: [DONE]\n\n"
    )
    expect { described_class.chat(request: 'Hi', quiet: true) }.to raise_error(RuntimeError, /before response.completed/)
  end

  it 'preserves native tool outputs from done events when completion has only metadata' do
    reasoning = { type: 'reasoning', id: 'rs_1', encrypted_content: 'fake-encrypted-reasoning' }
    call = { type: 'function_call', id: 'fc_1', call_id: 'call_1', name: 'shell', arguments: '{"cmd":"pwd"}' }
    expect(RestClient::Request).to receive(:execute) do |request|
      expect(request[:url]).to end_with('/codex/responses')
      body = JSON.parse(request[:payload], symbolize_names: true)
      expect(body[:instructions]).to eq('Use tools')
      expect(body[:tools].first).to include(type: 'function', name: 'shell')
      expect(body[:tool_choice]).to eq(type: 'function', name: 'shell')
      event('response.output_item.done', output_index: 1, item: call) +
        event('response.output_item.done', output_index: 0, item: reasoning) +
        event('response.completed', response: completed.except(:output))
    end
    result = described_class.chat_with_tools(
      messages: [{ role: 'system', content: 'Use tools' }, { role: 'user', content: 'Hi' }],
      tools: [{ type: 'function', function: { name: 'shell' } }],
      tool_choice: { type: 'function', function: { name: 'shell' } }
    )
    expect(result[:assistant_message][:_native_content]).to eq([reasoning, call])
    expected_calls = [{ id: 'call_1', type: 'function', function: { name: 'shell', arguments: '{"cmd":"pwd"}' } }]
    expect(result[:assistant_message][:tool_calls]).to eq(expected_calls)
  end

  it 'uses Platform when a failed OAuth refresh falls back to an API key' do
    engine[:base_uri] = 'https://chatgpt.com/backend-api/codex/'
    engine[:oauth].merge!(expires_at: 1, refresh_token: 'fake-refresh')
    expect(RestClient::Request).to receive(:execute) do |request|
      expect(request[:url]).to eq('https://api.openai.com/v1/chat/completions')
      expect(request[:headers][:authorization]).to eq('Bearer fake-api-key')
      expect(request[:headers]).not_to have_key('ChatGPT-Account-Id')
      expect(JSON.parse(request[:payload])).to eq('model' => 'gpt-4o', 'temperature' => 0.5, 'messages' => [])
      '{}'
    end
    described_class.send(:open_ai_rest_call,
                         rest_call: 'chat/completions', http_method: :post, non_interactive: true,
                         http_body: { model: 'gpt-4o', temperature: 0.5, messages: [] })
  end

  it 'preserves an explicitly configured HTTPS compatible proxy without duplicate slashes' do
    engine[:base_uri] = 'https://openai-proxy.example/codex/'
    expect(RestClient::Request).to receive(:execute) do |request|
      expect(request[:url]).to eq('https://openai-proxy.example/codex/responses')
      expect(request[:verify_ssl]).to eq(true)
      event('response.completed', response: completed)
    end
    described_class.chat(request: 'Hi')
  end

  it 'refuses to send subscription credentials to an insecure custom endpoint' do
    engine[:base_uri] = 'http://openai-proxy.example/codex'
    expect(RestClient::Request).not_to receive(:execute)
    expect { described_class.chat(request: 'Hi', quiet: true) }.to raise_error(ArgumentError, /HTTPS/)
  end

  it 'raises subscription HTTP failures instead of returning a blank answer' do
    allow(RestClient::Request).to receive(:execute).and_raise(RestClient::BadRequest)
    expect { described_class.chat(request: 'Hi') }.to raise_error(RestClient::BadRequest)
  end

  it 'does not follow subscription redirects to another auth endpoint' do
    expect(RestClient::Request).to receive(:execute) do |request|
      expect(request[:max_redirects]).to eq(0)
      event('response.completed', response: completed)
    end
    described_class.chat(request: 'Hi')
  end

  it 'round-trips encrypted reasoning and function items through the agent loop on a stateless tool continuation' do
    PWN::Config::Env[:ai][:active] = :openai
    native = [
      { type: 'reasoning', id: 'rs_1', encrypted_content: 'fake-encrypted-reasoning' },
      { type: 'function_call', id: 'fc_1', call_id: 'call_1', name: 'shell', arguments: '{}' }
    ]
    messages = [{ role: 'user', content: 'Hi' }]
    tools = [{ type: 'function', function: { name: 'shell' } }]
    expect(RestClient::Request).to receive(:execute).ordered do |request|
      body = JSON.parse(request[:payload], symbolize_names: true)
      expect(body[:include]).to include('reasoning.encrypted_content')
      event('response.completed', response: completed.merge(output: native))
    end
    first = described_class.chat_with_tools(messages: messages, tools: tools)
    messages += [first[:assistant_message], { role: 'tool', tool_call_id: 'call_1', content: 'ok' }]
    expect(RestClient::Request).to receive(:execute).ordered do |request|
      body = JSON.parse(request[:payload], symbolize_names: true)
      expected_input = [
        { role: 'user', content: 'Hi' }, *native,
        { type: 'function_call_output', call_id: 'call_1', output: 'ok' }
      ]
      expect(body[:input]).to eq(expected_input)
      event('response.completed', response: completed)
    end
    expect(PWN::AI::Agent::Loop.send(:call_engine, messages: messages, tools: tools)[:content]).to eq('Hello')
  end

  it 'does not offer or accept another tool when reading back a supplied result outside a running request' do
    PWN::Config::Env[:ai][:active] = :openai
    engine.merge!(server_tools: %w[web_search code_interpreter], tool_choice: 'required')
    previous = { id: 'old', type: 'function', function: { name: 'fixture_lookup', arguments: '{}' } }
    messages = [{ role: 'user', content: 'What did the lookup return?' }, { role: 'assistant', tool_calls: [previous] },
                { role: 'tool', tool_call_id: 'old', content: 'blue' }]
    expect(PWN::AI::Agent::Dispatch).not_to receive(:call)
    expect(RestClient::Request).to receive(:execute).once do |request|
      body = JSON.parse(request[:payload], symbolize_names: true)
      expect(body.keys).not_to include(:tools, :tool_choice)
      expect(body[:input].last).to eq(type: 'function_call_output', call_id: 'old', output: 'blue')
      unexpected = { type: 'function_call', call_id: 'new', name: 'fixture_lookup', arguments: '{}' }
      event('response.completed', response: completed.merge(output: [unexpected]))
    end
    expect do
      PWN::AI::Agent::Loop.send(:call_engine, messages: messages, tools: [{ type: 'function', function: { name: 'fixture_lookup' } }])
    end.to raise_error(RuntimeError, /requested another tool/)
  end

  it 'rejects an unmatched result in standalone history before making a request' do
    PWN::Config::Env[:ai][:active] = :openai
    messages = [{ 'role' => 'user', 'content' => 'What was the result?' },
                { 'role' => 'tool', 'tool_call_id' => 'missing', 'content' => 'blue' }]
    expect(RestClient::Request).not_to receive(:execute)
    expect { PWN::AI::Agent::Loop.send(:call_engine, messages: messages) }.to raise_error(ArgumentError, /matching tool call/)
  end

  it 'keeps native call IDs and out-of-order results, returning only the public reply' do
    PWN::Config::Env[:ai][:active] = :openai
    native = %w[first second].map { |id| { 'type' => 'function_call', 'call_id' => id, 'name' => 'fixture_lookup', 'arguments' => '{}' } }
    messages = [{ 'role' => 'user', 'content' => 'Read back the two colors.' }, { 'role' => 'assistant', '_native_content' => native },
                { 'role' => 'tool', 'tool_call_id' => 'second', 'content' => 'gold' }, { 'role' => 'tool', 'tool_call_id' => 'first', 'content' => 'blue' }]
    expect(RestClient::Request).to receive(:execute).once do |request|
      body = JSON.parse(request[:payload])
      expect(body['input'][1, 2]).to eq(native)
      expect(body['input'].last(2).map { |row| row.values_at('call_id', 'output') }).to eq([%w[second gold], %w[first blue]])
      event('response.completed', response: completed)
    end
    expect(PWN::AI::Agent::Loop.send(:call_engine, messages: messages)).to eq(role: 'assistant', content: 'Hello', tool_calls: [])
  end

  it 'does not invent an empty function output from a bare result ID' do
    PWN::Config::Env[:ai][:active] = :openai
    call = { id: 'previous', type: 'function', function: { name: 'fixture_lookup', arguments: '{}' } }
    messages = [{ role: 'assistant', tool_calls: [call] }, { role: 'tool', tool_call_id: 'previous' }]
    expect(RestClient::Request).not_to receive(:execute)
    expect { PWN::AI::Agent::Loop.send(:call_engine, messages: messages) }.to raise_error(ArgumentError, /tool result/i)
  end

  it 'routes a newly enrolled credential to subscription Responses immediately' do
    allow($stdin).to receive(:tty?).and_return(true)
    allow($stdout).to receive(:tty?).and_return(true)
    engine[:oauth] = { enroll: true }
    allow(described_class).to receive(:obtain_oauth_bearer_token) do |oauth|
      oauth[:account_id] = 'new-account'
      'new-fake-token'
    end
    expect(RestClient::Request).to receive(:execute) do |request|
      expect(request[:url]).to eq('https://chatgpt.com/backend-api/codex/responses')
      expect(request[:headers]).to include(authorization: 'Bearer new-fake-token', 'ChatGPT-Account-Id' => 'new-account')
      event('response.completed', response: completed)
    end
    described_class.chat(request: 'Hi')
  end

  it 'uses a refreshed OAuth credential even when a Platform key is configured' do
    engine[:oauth].merge!(expires_at: 1, refresh_token: 'fake-refresh')
    allow(described_class).to receive(:refresh_oauth_bearer_token).and_return('refreshed-fake-token')
    expect(RestClient::Request).to receive(:execute) do |request|
      expect(request[:url]).to eq('https://chatgpt.com/backend-api/codex/responses')
      expect(request[:headers][:authorization]).to eq('Bearer refreshed-fake-token')
      event('response.completed', response: completed)
    end
    described_class.chat(request: 'Hi')
  end

  it 'lists Codex models with the required client_version query parameter' do
    expect(RestClient::Request).to receive(:execute) do |request|
      expect(request[:method]).to eq(:get)
      expect(request[:url]).to eq('https://chatgpt.com/backend-api/codex/models')
      expect(request[:headers][:params]).to include(client_version: '1.0.0')
      expect(request[:headers][:authorization]).to eq('Bearer fake-oauth-token')
      { data: [{ id: 'gpt-5.5' }] }.to_json
    end
    models = described_class.get_models
    expect(models[:data].first[:id]).to eq('gpt-5.5')
  end

  it 'maps a Codex slug catalog onto data[].id for /model list llms' do
    expect(RestClient::Request).to receive(:execute) do |request|
      expect(request[:method]).to eq(:get)
      expect(request[:url]).to eq('https://chatgpt.com/backend-api/codex/models')
      { models: [{ slug: 'gpt-6-astra', display_name: 'GPT-6-Astra' }] }.to_json
    end
    models = described_class.get_models
    expect(models[:data].first[:id]).to eq('gpt-6-astra')
  end

  it 'lists Platform models without a Codex client_version query' do
    engine[:oauth] = {}
    expect(RestClient::Request).to receive(:execute) do |request|
      expect(request[:method]).to eq(:get)
      expect(request[:url]).to eq('https://api.openai.com/v1/models')
      params = request.dig(:headers, :params)
      expect(params).to be_nil.or(satisfy { |row| row.nil? || row[:client_version].to_s.empty? })
      { data: [{ id: 'gpt-4o' }] }.to_json
    end
    models = described_class.get_models
    expect(models[:data].first[:id]).to eq('gpt-4o')
  end

  it 'leaves API-key text chat on Chat Completions with its original parameters' do
    engine[:oauth] = {}
    expect(RestClient::Request).to receive(:execute) do |request|
      expect(request[:url]).to eq('https://api.openai.com/v1/chat/completions')
      expect(request[:headers]).not_to have_key('ChatGPT-Account-Id')
      body = JSON.parse(request[:payload], symbolize_names: true)
      expect(body).to include(temperature: 0.5, max_completion_tokens: 16_384)
      expect(body.keys & %i[stream store input include]).to be_empty
      { choices: [{ message: { role: 'assistant', content: 'API answer' } }] }.to_json
    end
    expect(described_class.chat(request: 'Hi', temp: 0.5)[:choices].last[:content]).to eq('API answer')
  end

  %w[gpt-4o gpt-5.5].each do |model|
    it "leaves API-key tool routing and token caps unchanged for #{model}" do
      engine[:oauth] = {}
      expect(RestClient::Request).to receive(:execute) do |request|
        body = JSON.parse(request[:payload], symbolize_names: true)
        expect(body.keys & %i[stream store include]).to be_empty
        if model == 'gpt-4o'
          expect(request[:url]).to eq('https://api.openai.com/v1/chat/completions')
          expect(body[:max_completion_tokens]).to eq(16_384)
          expect(body[:messages].first).not_to have_key(:_native_content)
          { choices: [{ message: { role: 'assistant', content: 'API answer' } }] }.to_json
        else
          expect(request[:url]).to eq('https://api.openai.com/v1/responses')
          expect(body[:max_output_tokens]).to eq(16_384)
          completed.to_json
        end
      end
      described_class.chat_with_tools(model: model, messages: [{ role: 'user', content: 'Hi', _native_content: [] }])
    end
  end

  it 'collects all completed text parts from a CRLF multiline SSE event' do
    completed[:output].first[:content] << { type: 'output_text', text: ' world' }
    payload = JSON.pretty_generate(type: 'response.completed', response: completed)
    sse = ": heartbeat\r\n\r\nevent: response.completed\r\n#{payload.lines.map { |line| "data: #{line.chomp}\r\n" }.join}\r\n"
    allow(RestClient::Request).to receive(:execute).and_return(sse)
    expect(described_class.chat(request: 'Hi')[:choices].last[:content]).to eq('Hello world')
  end

  it 'rejects a truncated final SSE frame even when its JSON is complete' do
    allow(RestClient::Request).to receive(:execute).and_return(event('response.completed', response: completed).rstrip)
    expect { described_class.chat(request: 'Hi', quiet: true) }.to raise_error(RuntimeError, /before response.completed/)
  end
end

RSpec.describe PWN::AI::Providers::OpenAI, 'model catalog authentication' do
  let(:engine) { { oauth: true } }

  before do
    stub_const('PWN::Config::Env', { ai: { providers: { openai: engine } } })
    allow($stdin).to receive(:tty?).and_return(true)
    allow($stdout).to receive(:tty?).and_return(true)
    allow(described_class).to receive(:sleep)
    allow(PWN::HTTP::TransparentBrowser).to receive(:open).with(browser_type: :rest).and_return(browser: RestClient)
  end

  %i[stdin stdout flag environment].each do |reason|
    it "does not enroll or ask for a key when model listing is noninteractive via #{reason}" do
      allow($stdin).to receive(:tty?).and_return(false) if reason == :stdin
      allow($stdout).to receive(:tty?).and_return(false) if reason == :stdout
      if reason == :environment
        allow(ENV).to receive(:[]).and_call_original
        allow(ENV).to receive(:[]).with('PWN_NONINTERACTIVE').and_return('1')
      end
      engine[:oauth] = { enroll: true }
      expect(PWN::Auth::Prompt).not_to receive(:mask_password)
      expect(RestClient::Request).not_to receive(:execute)
      expect { described_class.get_models(non_interactive: reason == :flag) }.to raise_error(ArgumentError, /credential/i)
    end
  end

  it 'rejects malformed OAuth settings even with a valid key, before any request' do
    engine.merge!(oauth: 'false', key: 'fixture-key')
    expect(RestClient::Request).not_to receive(:execute)
    expect { described_class.get_models }.to raise_error(ArgumentError, /oauth/i)
  end

  [nil, false, {}, { client_id: 'fixture-client' }, { enroll: 'true' }].each do |setting|
    it "never interprets a missing key and #{setting.inspect} as automatic enrollment consent" do
      engine[:oauth] = setting
      expect(PWN::Auth::Prompt).to receive(:mask_password).once.and_return('typed-fixture-key')
      expect(RestClient::Request).to receive(:execute).once.with(hash_including(method: :get, url: 'https://api.openai.com/v1/models', headers: hash_including(authorization: 'Bearer typed-fixture-key'))).and_return('{"data":[]}')
      expect(described_class.get_models[:data]).to be_empty
    end
  end

  it 'never substitutes a Platform key when explicit device enrollment needs an interactive terminal' do
    engine[:key] = 'fixture-key'
    expect(RestClient::Request).not_to receive(:execute)
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
    expect { described_class.get_models(non_interactive: true) }.to raise_error(ArgumentError, /credential/i)
  end

  it 'allows the configured key on a background lookup after a failed silent refresh without enrollment consent' do
    engine.merge!(key: 'fixture-key', oauth: { refresh_token: 'expired-fixture', account_id: 'unused-account' })
    denied = RestClient::ExceptionWithResponse.new(double(code: 401, body: 'fixture-private'))
    expect(RestClient::Request).to receive(:execute).with(hash_including(method: :post, url: %r{/oauth/token\z})).ordered.and_raise(denied)
    expect(RestClient::Request).to receive(:execute).with(hash_including(method: :get, url: 'https://api.openai.com/v1/models')).ordered do |req|
      expect(req[:headers]).to include(authorization: 'Bearer fixture-key', params: nil)
      expect(req[:headers]).not_to have_key('ChatGPT-Account-Id')
      '{"data":[{"id":"platform-fixture"}]}'
    end
    expect do
      expect(described_class.get_models(non_interactive: true)[:data]).to eq([{ id: 'platform-fixture' }])
    end.not_to output(/fixture-private/).to_stderr
  end

  it 'never uses a configured Platform key after denied interactive device consent' do
    engine[:key] = 'fixture-key'
    expect(RestClient::Request).to receive(:execute).with(hash_including(method: :post, url: %r{/deviceauth/usercode\z})).ordered.and_return(
      double(body: { device_auth_id: 'fixture-device', user_code: 'fixture-code', interval: 1 }.to_json)
    )
    expect(RestClient::Request).to receive(:execute).with(hash_including(method: :post, url: %r{/deviceauth/token\z})).ordered.and_return(
      double(body: { error: 'access_denied' }.to_json)
    )
    expect { described_class.get_models }.to raise_error(RuntimeError, /denied/i)
    expect(engine[:oauth]).to be(true)
  end

  it 'rejects non-string cached credentials and never sends a malformed Authorization header' do
    engine.merge!(oauth: { bearer_token: { private: 'fixture-private' } }, key: false)
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
    expect(RestClient::Request).not_to receive(:execute)
    expect { described_class.get_models(non_interactive: true) }.to raise_error(ArgumentError, /credential/i)
  end

  it 'rejects a remote HTTP Platform base before opening the credential transport' do
    engine.merge!(oauth: false, key: 'fixture-key', base_uri: 'http://catalog.example.test/v1')
    expect(PWN::HTTP::TransparentBrowser).not_to receive(:open)
    expect(RestClient::Request).not_to receive(:execute)
    expect { described_class.get_models(non_interactive: true) }.to raise_error(ArgumentError, /HTTPS/)
  end

  it 'uses the selected Platform key at a custom verified HTTPS catalog base' do
    engine.merge!(oauth: false, key: 'fixture-key', base_uri: 'https://catalog.example.test:8443/v1/')
    expected = hash_including(
      method: :get, url: 'https://catalog.example.test:8443/v1/models', verify_ssl: true, max_redirects: 0,
      headers: hash_including(authorization: 'Bearer fixture-key')
    )
    expect(RestClient::Request).to receive(:execute).once.with(expected).and_return('{"data":[{"id":"fixture-model"}]}')
    expect(described_class.get_models(non_interactive: true)[:data]).to eq([{ id: 'fixture-model' }])
  end

  it 'rejects malformed or credential-bearing Codex endpoints before model I/O without echoing the URL' do
    engine[:oauth] = { bearer_token: 'fixture-access' }
    expect(RestClient::Request).not_to receive(:execute)
    ['https:/fixture-private', 'https://user:fixture-private@proxy.invalid', 'https://proxy.invalid/bad fixture-private'].each do |url|
      engine[:base_uri] = url
      expect { described_class.get_models }.to raise_error(ArgumentError, /HTTPS/i) { |e| expect(e.full_message).not_to include('fixture-private') }
    end
  end

  it 'rejects an expired JWT even if the cached expiry is later' do
    now = Time.now.to_i
    jwt = "fixture.#{Base64.urlsafe_encode64({ exp: now - 1 }.to_json, padding: false)}.sig"
    engine[:oauth] = { bearer_token: jwt, expires_at: now + 600 }
    expect(RestClient::Request).not_to receive(:execute)
    expect { described_class.get_models(non_interactive: true) }.to raise_error(ArgumentError, /credential/i)
  end

  context 'at the Net::HTTP boundary' do
    before do
      @wire = []
      @replies = []
      @rest_log = StringIO.new
      allow(Netrc).to receive(:read).and_return({})
      allow(RestClient).to receive(:log).and_return(@rest_log)
      allow_any_instance_of(Net::HTTP).to receive(:start) { |http, &block| block.call(http) }
      allow_any_instance_of(Net::HTTP).to receive(:request) do |http, request, _body = nil, &block|
        @wire << [http.address, request.method, request.path, request['Authorization'], http.verify_mode]
        raise IndexError, 'Unexpected HTTP request' if @replies.empty?

        status, body, headers = @replies.shift
        io = Net::BufferedIO.new(StringIO.new("HTTP/1.1 #{status}\r\n#{headers}Content-Length: #{body.bytesize}\r\n\r\n#{body}"))
        reply = Net::HTTPResponse.read_new(io)
        reply.reading_body(io, true) { block&.call(reply) }
        reply
      end
    end

    it 'completes device consent through verified HTTPS provider posts before using the Codex models endpoint' do
      engine[:key] = 'fixture-key'
      allow(described_class).to receive(:persist_oauth_to_vault).and_return(false)
      catalog = ['200 OK', '{"models":[{"slug":"fixture-model"}]}']
      @replies = [
        ['200 OK', '{"device_auth_id":"device","user_code":"CODE","interval":1}'], ['403 Forbidden', ''], ['404 Not Found', ''],
        ['200 OK', '{"authorization_code":"authorization","code_verifier":"verifier"}'],
        ['200 OK', '{"access_token":"fresh-access","refresh_token":"fresh-refresh"}'], catalog, catalog
      ]
      2.times { expect(described_class.get_models[:data].first[:id]).to eq('fixture-model') }
      expected = [
        ['auth.openai.com', 'POST', '/api/accounts/deviceauth/usercode', nil],
        *Array.new(3, ['auth.openai.com', 'POST', '/api/accounts/deviceauth/token', nil]),
        ['auth.openai.com', 'POST', '/oauth/token', nil],
        *Array.new(2, ['chatgpt.com', 'GET', '/backend-api/codex/models?client_version=1.0.0', 'Bearer fresh-access'])
      ]
      expect(@wire.map { |req| req.first(4) }).to eq(expected)
      expect(engine[:oauth]).to include(enroll: true, bearer_token: 'fresh-access', refresh_token: 'fresh-refresh')
      expect(@wire.map(&:last)).to all(eq(OpenSSL::SSL::VERIFY_PEER))
      expect(@rest_log.string).to be_empty
    end

    it 'keeps a failed refresh and the background Platform key out of RestClient logging' do
      engine.merge!(key: 'fixture-key', oauth: { refresh_token: 'fixture-refresh' })
      @replies = [['401 Unauthorized', 'private-error'], ['200 OK', '{"data":[]}']]
      expect(described_class.get_models(non_interactive: true)[:data]).to be_empty
      expect(@wire.map { |row| row.first(4) }).to eq([['auth.openai.com', 'POST', '/oauth/token', nil], ['api.openai.com', 'GET', '/v1/models', 'Bearer fixture-key']])
      expect(@rest_log.string).to be_empty
    end

    it 'rejects a redirect on a refresh grant without a second request or any raw diagnostics' do
      @replies = [['303 See Other', 'fixture-private', "Location: http://redirect.invalid/\r\n"], ['200 OK', '{"access_token":"wrong"}']]
      expect { described_class.refresh_oauth_bearer_token(refresh_token: 'fixture-refresh') }.to raise_error(RuntimeError, /HTTP 303/) { |e| expect(e.full_message).not_to include('fixture-private') }
      expect(@wire.map(&:first)).to eq(['auth.openai.com'])
      expect(@rest_log.string).to be_empty
    end

    it 'does not forward a Platform key on a list redirect or expose its body in the error' do
      engine.merge!(key: 'fixture-key', oauth: false)
      @replies = [['302 Found', 'fixture-private', "Location: http://redirect.invalid/\r\n"], ['200 OK', '{"data":[]}']]
      expect { described_class.get_models }.to raise_error(RestClient::ExceptionWithResponse, /302/) { |e| expect(e.full_message).not_to include('fixture-private') }
      expect(@wire.map(&:first)).to eq(['api.openai.com'])
    end

    it 'redacts quota and JSON parse details on authenticated model lookups' do
      engine[:oauth] = { bearer_token: 'fixture-access' }
      @replies = [['429 Too Many Requests', '{"error":"insufficient_quota","detail":"fixture-private"}'], ['200 OK', 'fixture-private is not JSON']]
      expect do
        expect { described_class.get_models }.to raise_error(RestClient::TooManyRequests, /429/) { |e| expect(e.full_message).not_to include('fixture-private') }
      end.not_to output(/fixture-private/).to_stderr
      expect { described_class.get_models }.to raise_error(ArgumentError, /catalog/i) { |e| expect(e.full_message).not_to include('fixture-private') }
      expect(@wire.size).to eq(2)
    end
  end

  [nil, false, {}].each do |setting|
    it "uses only the configured Platform key for OAuth setting #{setting.inspect}" do
      engine.merge!(oauth: setting, key: 'fixture-key')
      expect(RestClient::Request).to receive(:execute).once do |req|
        expect(req).to include(method: :get, url: 'https://api.openai.com/v1/models')
        expect(req[:headers]).to include(authorization: 'Bearer fixture-key', params: nil)
        expect(req[:headers]).not_to have_key('ChatGPT-Account-Id')
        { data: [{ id: 'platform-fixture' }] }.to_json
      end
      expect(described_class.get_models[:data]).to eq([{ id: 'platform-fixture' }])
    end
  end
end
