# frozen_string_literal: true

require 'spec_helper'

describe PWN::AI::Providers::Anthropic do
  describe 'Claude API authentication' do
    let(:engine) { {} }
    let(:requests) { [] }
    let(:response_status) { '200 OK' }
    let(:response_headers) { '' }
    let(:response_body) { '{"data":[{"id":"fixture-model"}]}' }

    before do
      stub_const('PWN::Config::Env', { ai: { providers: { anthropic: engine } } })
      allow(Netrc).to receive(:read).and_return(Hash.new { %w[fixture-user fixture-password] })
      expect(RestClient).not_to receive(:post)
      expect($stdin).not_to receive(:gets)
      allow_any_instance_of(Net::HTTP).to receive(:start) { |http, &block| block.call(http) }
      allow_any_instance_of(Net::HTTP).to receive(:request) do |http, request, _body = nil, &block|
        requests << [http.address, request]
        io = Net::BufferedIO.new(StringIO.new("HTTP/1.1 #{response_status}\r\n#{response_headers}Content-Length: #{response_body.bytesize}\r\n\r\n#{response_body}"))
        reply = Net::HTTPResponse.read_new(io)
        reply.reading_body(io, true) { block&.call(reply) }
        reply
      end
    end

    it 'lists models with an explicitly supplied Claude Platform token and no first-party identity headers' do
      engine.merge!(key: 'fixture-api-key', oauth: { platform_access_token: 'fixture-platform', beta_flags: 'ignored', user_agent: 'ignored' })
      expect(described_class.get_models).to eq([{ id: 'fixture-model' }])
      expect(requests.length).to eq(1)
      host, request = requests.first
      expect([host, request.method, request.path]).to eq(['api.anthropic.com', 'GET', '/v1/models'])
      expect(request['authorization']).to eq('Bearer fixture-platform')
      expect(request['anthropic-version']).to eq('2023-06-01')
      expect(request.to_hash.keys & %w[x-api-key anthropic-beta anthropic-dangerous-direct-browser-access x-app]).to be_empty
      expect(request['user-agent'].to_s).not_to match(/claude-cli|ignored/i)
    end

    it 'sends the Console key without ambient Basic authorization' do
      engine.merge!(base_uri: 'https://gateway.invalid/v1', key: 'fixture-key')
      expect(described_class.get_models(non_interactive: true)).to eq([{ id: 'fixture-model' }])
      host, request = requests.fetch(0)
      expect(host).to eq('gateway.invalid')
      expect(request['x-api-key']).to eq(engine.fetch(:key))
      expect(request.key?('authorization')).to be(false)
    end

    it 'never sends a platform bearer to another host, insecure transport, or a URL with userinfo' do
      engine.merge!(key: 'fixture-key', oauth: { platform_access_token: 'fixture-platform' })
      ['http://api.anthropic.com/v1', 'https://api.anthropic.com.other.invalid/v1', 'https://other.invalid/v1', 'http://localhost:8080/v1',
       'https://api.anthropic.com@other.invalid/v1', 'https://api.anthropic.com:8443/v1'].each do |base|
        engine[:base_uri] = base
        expect { described_class.get_models }.to raise_error(ArgumentError, %r{https://api\.anthropic\.com/v1})
      end
      expect(requests).to be_empty
    end

    context 'when the API redirects to a new origin' do
      let(:response_status) { '302 Found' }
      let(:response_headers) { "Location: https://other.invalid/catalog\r\n" }

      it 'does not forward either credential to the redirect target' do
        [{ oauth: { platform_access_token: 'fixture-platform' } }, { key: 'fixture-private-key' }].each do |config|
          engine.replace(config)
          requests.clear
          expect { described_class.get_models }.to raise_error(RuntimeError, /302/)
          expect(requests.map(&:first)).to eq(['api.anthropic.com'])
        end
      end
    end

    it 'does not disclose credentials to an enabled RestClient wire logger' do
      wire_log = StringIO.new
      allow(RestClient).to receive(:log).and_return(wire_log)
      [{ oauth: { platform_access_token: 'private-fixture-platform' } }, { key: 'private-fixture-key' }].each do |config|
        engine.replace(config)
        expect(described_class.get_models).to eq([{ id: 'fixture-model' }])
      end
      expect(wire_log.string).not_to include('private-fixture')
    end

    context 'when the Claude API rejects a platform bearer' do
      let(:response_status) { '401 Unauthorized' }
      let(:response_body) { 'private-response containing private-fixture-platform' }

      it 'reports how to renew the token without echoing the response, refreshing or switching to the key' do
        engine.merge!(key: 'alternate-key', oauth: { platform_access_token: 'private-fixture-platform' })
        expect { described_class.get_models }.to raise_error(RuntimeError, /HTTP 401.*ant auth print-credentials --access-token/) do |error|
          expect(error.full_message).not_to include('private-fixture-platform', 'private-response')
          expect(error.cause).to be_nil
        end
        expect(requests.length).to eq(1)
      end
    end

    context 'when the upstream error body contains credentials' do
      let(:response_status) { '400 Bad Request' }
      let(:response_body) { 'private-response' }

      it 'reports only the HTTP status' do
        engine[:key] = 'fixture-key'
        expect { described_class.get_models }.to raise_error(RuntimeError, /HTTP 400/) do |error|
          expect(error.full_message).not_to include('private-response')
        end
      end
    end

    it 'gives setup instructions without prompting when a model listing forbids interaction' do
      allow($stdin).to receive(:tty?).and_return(true)
      allow($stdout).to receive(:tty?).and_return(true)
      expect(PWN::Auth::Prompt).not_to receive(:mask_password)
      expect { described_class.get_models(non_interactive: true) }.to raise_error(RuntimeError, /ai\.anthropic\.key/)
      expect(requests).to be_empty
    end

    it 'only prompts a terminal operator for a masked Console API key, not an OAuth code' do
      engine.merge!(key: 'required - API key', oauth: { platform_access_token: 'optional - platform token' })
      allow(ENV).to receive(:[]).and_call_original
      allow(ENV).to receive(:[]).with('PWN_NONINTERACTIVE').and_return(nil)
      allow($stdin).to receive(:tty?).and_return(true)
      allow($stdout).to receive(:tty?).and_return(true)
      expect(PWN::Auth::Prompt).to receive(:mask_password).with(prompt: 'Anthropic Console API key').and_return('fixture-prompted-key')
      expect(described_class.get_models).to eq([{ id: 'fixture-model' }])
      expect(requests.last.last['x-api-key']).to eq('fixture-prompted-key')
    end

    it 'will not prompt or use ambient credentials when either stream is not a terminal' do
      expect(ENV).not_to receive(:[]).with('ANTHROPIC_AUTH_TOKEN')
      expect(ENV).not_to receive(:[]).with('ANTHROPIC_API_KEY')
      expect(PWN::Auth::Prompt).not_to receive(:mask_password)
      [[true, false], [false, true]].each do |input_tty, output_tty|
        allow($stdin).to receive(:tty?).and_return(input_tty)
        allow($stdout).to receive(:tty?).and_return(output_tty)
        expect { described_class.get_models }.to raise_error(RuntimeError, /ai\.anthropic\.key/)
      end
      expect(requests).to be_empty
    end

    it 'treats the configured interaction flag as a prompt restriction, not a retired grant' do
      allow(ENV).to receive(:[]).and_call_original
      allow(ENV).to receive(:[]).with('PWN_NONINTERACTIVE').and_return(nil)
      allow($stdin).to receive(:tty?).and_return(true)
      allow($stdout).to receive(:tty?).and_return(true)
      engine[:oauth] = { non_interactive: true }
      expect { described_class.get_models(non_interactive: false) }.to raise_error(/No Claude API credentials configured/)
      expect(requests).to be_empty

      engine[:oauth][:non_interactive] = false
      expect(PWN::Auth::Prompt).to receive(:mask_password).once.and_return('fixture-console')
      expect(described_class.get_models).to eq([{ id: 'fixture-model' }])
      expect(requests.length).to eq(1)
    end

    context 'when the model endpoint returns invalid JSON' do
      let(:response_body) { 'private-non-json-response' }

      it 'reports a catalog error without including the raw response' do
        engine[:oauth] = { platform_access_token: 'fixture-platform' }
        expect { described_class.get_models }.to raise_error(RuntimeError, /invalid JSON/) do |error|
          expect(error.full_message).not_to include('private-non-json-response')
        end
      end
    end

    it 'fails an explicit enrollment request instead of silently switching to API-key billing' do
      [true, { enroll: true }].each do |oauth|
        engine.merge!(key: 'fixture-key', oauth: oauth)
        expect { described_class.get_models }.to raise_error(RuntimeError, %r{Pro/Max.*ant auth login})
      end
      expect(requests).to be_empty
    end

    it 'explains the migration for legacy settings without prompting or sending them' do
      allow($stdin).to receive(:tty?).and_return(true)
      allow($stdout).to receive(:tty?).and_return(true)
      expect(PWN::Auth::Prompt).not_to receive(:mask_password)
      [{ bearer_token: 'retired-access' }, { refresh_token: 'retired-refresh' }, { client_id: 'retired-id' },
       { expires_at: 123 }, { access_token: 'not-selected' }].each do |oauth|
        engine[:oauth] = oauth
        expect { described_class.get_models }.to raise_error(RuntimeError, /ai\.anthropic\.oauth\.platform_access_token/)
      end
      expect(requests).to be_empty
    end

    it 'refuses known retired grants copied into either supported credential field' do
      [{ oauth: { platform_access_token: 'retired-access', bearer_token: 'retired-access' } },
       { key: 'retired-refresh', oauth: { refresh_token: 'retired-refresh' } },
       { oauth: { platform_access_token: 'sk-ant-ort01-fixture' } }, { key: 'sk-ant-oat01-fixture' }].each do |config|
        engine.replace(config)
        expect { described_class.get_models }.to raise_error(RuntimeError, /ant auth login/)
      end
      expect(requests).to be_empty
    end

    it 'accepts a workspace access token even when its opaque prefix is shared with other grants' do
      engine[:oauth] = { platform_access_token: 'sk-ant-oat01-workspace-fixture', enroll: true }
      expect(described_class.get_models).to eq([{ id: 'fixture-model' }])
      expect(requests.last.last['authorization']).to eq('Bearer sk-ant-oat01-workspace-fixture')
    end

    context 'when calling the Messages API with workspace credentials' do
      let(:response_body) { '{"type":"message","content":[{"type":"text","text":"fixture reply"}]}' }

      it 'uses the ordinary API bearer on the inference route without subscription headers' do
        engine.merge!(model: 'fixture-model', oauth: { platform_access_token: 'fixture-workspace' })
        expect(described_class.chat(request: 'hello')[:choices].last[:content]).to eq('fixture reply')
        host, request = requests.fetch(0)
        expect([host, request.method, request.path]).to eq(['api.anthropic.com', 'POST', '/v1/messages'])
        expect(request['authorization']).to eq('Bearer fixture-workspace')
        expect(request.to_hash.keys & %w[x-api-key anthropic-beta anthropic-dangerous-direct-browser-access x-app]).to be_empty
      end
    end

    it 'rejects malformed bearer values before building or logging an HTTP header instead of using a competing key' do
      engine[:key] = 'fixture-key'
      [true, { token: 'private-fixture' }, "private-fixture\r\nX-Test: injected", 'Bearer private-fixture'].each do |token|
        engine[:oauth] = { platform_access_token: token }
        expect { described_class.get_models }.to raise_error(ArgumentError, /platform_access_token/) do |error|
          expect(error.message).not_to include('private-fixture')
        end
      end
      expect(requests).to be_empty
    end

    it 'keeps private x-api-key endpoints working with empty, placeholder or retired OAuth settings' do
      engine.merge!(base_uri: 'https://gateway.invalid/v1', key: 'fixture-key')
      [nil, false, {}, { enroll: 'optional - boolean', platform_access_token: 'optional - access token', client_id: 'optional - client' },
       { bearer_token: 'retired-access', refresh_token: 'retired-refresh' }].each do |oauth|
        engine[:oauth] = oauth
        expect(described_class.get_models).to eq([{ id: 'fixture-model' }])
        host, request = requests.last
        expect([host, request['x-api-key'], request['authorization']]).to eq(['gateway.invalid', 'fixture-key', nil])
      end
    end

    it 'rejects remote HTTP and malformed Console key endpoints before opening the transport' do
      engine[:key] = 'fixture-key'
      expect(PWN::HTTP::TransparentBrowser).not_to receive(:open)
      %w[http://gateway.invalid/v1 http://10.0.0.8/v1 http://localhost.example.invalid/v1
         /relative/v1 https:///no-host https://gateway.invalid/v1#fragment].each do |base|
        engine[:base_uri] = base
        expect { described_class.get_models(non_interactive: true) }.to raise_error(ArgumentError, /HTTPS/) do |error|
          expect(error.full_message).not_to include(base, engine.fetch(:key))
        end
      end
      expect(requests).to be_empty
    end

    it 'allows Console keys at configured HTTPS gateways and HTTP loopback endpoints' do
      engine[:key] = 'fixture-key'
      allow(RestClient).to receive(:proxy_set?).and_return(true)
      allow(RestClient).to receive(:proxy).and_return('http://proxy.invalid:8080')
      route = nil
      allow_any_instance_of(Net::HTTP).to receive(:start) do |http, &block|
        route = [http.port, http.use_ssl?, http.proxy_from_env? ? :environment : http.proxy_address]
        block.call(http)
      end
      %w[HTTPS://gateway.invalid:8443/workspace/v1 http://localhost:8080/v1 http://127.0.0.1:8080/v1 http://[::1]:8080/v1].each do |base|
        engine[:base_uri] = base
        expect(described_class.get_models(non_interactive: true)).to eq([{ id: 'fixture-model' }])
        host, request = requests.last
        uri = URI.parse(base)
        tls = uri.is_a?(URI::HTTPS)
        expect(route).to eq([uri.port, tls, ('proxy.invalid' if tls)])
        expect([host, request.path]).to eq([uri.hostname, "#{uri.path}/models"])
        expect(request['x-api-key']).to eq(engine.fetch(:key))
        expect(request.key?('authorization')).to be(false)
      end
    end

    %i[obtain_oauth_bearer_token refresh_oauth_bearer_token].each do |entrypoint|
      it "directs callers of #{entrypoint} to workspace sign-in without exchanging a grant" do
        expect do
          described_class.public_send(entrypoint, refresh_token: 'retired-fixture', token_uri: 'https://unused.invalid')
        end.to raise_error(RuntimeError, %r{Pro/Max.*ant auth login.*ant auth print-credentials --access-token.*ai\.anthropic\.oauth\.platform_access_token.*ai\.anthropic\.key}m)
      end
    end
  end
end

describe PWN::AI::Providers::Anthropic do
  it 'rejects cyclic and overdeep wire schema copies before stack exhaustion' do
    cycle = {}
    cycle[:properties] = cycle
    deep = {}
    10_000.times { deep = { properties: deep } }
    [cycle, deep].each do |schema|
      expect { described_class.send(:anthropic_input_schema, schema: schema) }.to raise_error(JSON::NestingError)
    end
  end

  it 'should display information for authors' do
    authors_response = PWN::AI::Providers::Anthropic
    expect(authors_response).to respond_to :authors
  end

  it 'should display information for existing help method' do
    help_response = PWN::AI::Providers::Anthropic
    expect(help_response).to respond_to :help
  end

  describe 'chat response handling (bug fix for empty response)' do
    before do
      allow(PWN::Config::Env).to receive(:[]).with(:ai).and_return(
        providers: { anthropic: {
          key: 'test-key',
          model: 'claude-3-haiku-20240307',
          temp: 0.7,
          system_role_content: 'You are a helpful assistant.',
          base_uri: 'https://api.anthropic.com/v1',
          max_prompt_length: 200_000
        } }
      )
    end

    it 'returns proper assistant content in choices for successful response' do
      allow(PWN::AI::Providers::Anthropic).to receive(:anthropic_rest_call).and_return(
        '{"id":"msg_test123","type":"message","role":"assistant","content":[{"type":"text","text":"This is a test response from Anthropic."}],"model":"claude-3-haiku-20240307","stop_reason":"end_turn","usage":{"input_tokens":5,"output_tokens":10}}'
      )
      response = PWN::AI::Providers::Anthropic.chat(request: 'Test request')
      expect(response).to be_a(Hash)
      expect(response[:choices]).to be_an(Array)
      expect(response[:choices].last[:role]).to eq('assistant')
      expect(response[:choices].last[:content]).to eq('This is a test response from Anthropic.')
      expect(response[:choices].last[:content]).not_to be_empty
    end

    it 'raises error on API error response instead of returning empty content' do
      allow(PWN::AI::Providers::Anthropic).to receive(:anthropic_rest_call).and_return(
        '{"type":"error","error":{"type":"invalid_request_error","message":"test error - no content"}}'
      )
      expect { PWN::AI::Providers::Anthropic.chat(request: 'Test') }.to raise_error(/Anthropic Error|invalid_request_error/)
    end
  end

  it 'does not expose get_plan_usage' do
    expect(described_class).not_to respond_to(:get_plan_usage)
  end

  describe 'prompt-cache breakpoint' do
    it 'chat_with_tools source emits PromptCache.anthropic_system_blocks' do
      src = File.read(described_class.method(:chat_with_tools).source_location.first)
      expect(src).to include('PromptCache.anthropic_system_blocks')
      expect(src).to include('PromptCache.enabled?')
    end
  end

  it 'drops root combinators from Anthropic input_schema without mutating registry schemas' do
    allow(PWN::Config::Env).to receive(:[]).with(:ai).and_return(
      providers: { anthropic: { key: 'test-key', model: 'claude-test', temp: 1, max_tokens: 100 } }
    )
    allow(PWN::AI::Agent::PromptCache).to receive(:enabled?).and_return(false) if defined?(PWN::AI::Agent::PromptCache)
    tools = PWN::AI::Agent::Registry.definitions(core_only: true)
    artifact = tools.find { |tool| tool.dig(:function, :name) == 'artifact_read' }
    original = artifact[:function][:parameters]
    nested = {
      type: 'object',
      properties: {
        item: { anyOf: [{ type: 'string' }, { type: 'object', properties: { handle: { type: 'string' } } }] }
      }
    }
    union = {
      'anyOf' => [
        { 'type' => 'object', 'properties' => { 'handle' => { 'type' => 'string' } }, 'required' => ['handle'] },
        { 'type' => 'object', 'properties' => { 'path' => { 'type' => 'string' } }, 'required' => ['path'] }
      ]
    }
    sent = tools + [
      { type: 'function', function: { name: 'nested_union', description: 'keep nested', parameters: nested } },
      { type: 'function', function: { name: 'root_union', description: 'flatten', parameters: union } }
    ]
    captured = nil
    allow(described_class).to receive(:anthropic_rest_call) do |opts|
      captured = opts[:http_body]
      '{"id":"msg_schema","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn"}'
    end

    described_class.chat_with_tools(messages: [{ role: 'user', content: 'hello' }], tools: sent, model: 'claude-test')

    expect(original).to have_key(:anyOf)
    wire = captured[:tools]
    names = wire.map { |tool| tool[:name] }
    read_at = names.index('artifact_read')
    expect(read_at).to eq(PWN::AI::Agent::Registry::CORE_TOOLS.index('artifact_read'))
    wire.each do |tool|
      schema = tool[:input_schema]
      expect(schema.keys.map(&:to_s)).not_to include('anyOf', 'oneOf', 'allOf')
    end
    read_schema = wire[read_at][:input_schema]
    expect(read_schema[:properties].keys.map(&:to_s)).to include('handle', 'path', 'ref')
    expect(read_schema[:description]).to include('handle', 'path', 'ref')
    expect(wire.find { |tool| tool[:name] == 'nested_union' }[:input_schema][:properties][:item]).to have_key(:anyOf)
    flat = wire.find { |tool| tool[:name] == 'root_union' }[:input_schema]
    expect(flat[:properties].keys.map(&:to_s)).to include('handle', 'path')
    expect(flat[:description]).to include('handle', 'path')
  end

  it 'does not force tool use on Anthropic models that reject tool_choice any and tool' do
    allow(PWN::Config::Env).to receive(:[]).with(:ai).and_return(
      providers: { anthropic: { key: 'test-key', model: 'claude-mythos-5', temp: 1, max_tokens: 100 } }
    )
    allow(PWN::AI::Agent::PromptCache).to receive(:enabled?).and_return(false) if defined?(PWN::AI::Agent::PromptCache)
    captured = nil
    allow(described_class).to receive(:anthropic_rest_call) do |opts|
      captured = opts[:http_body]
      '{"id":"msg_choice","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn"}'
    end
    tools = [{ type: 'function', function: { name: 'memory_recall', description: 'recall', parameters: { type: 'object', properties: {} } } }]
    messages = [{ role: 'user', content: 'hello' }]

    described_class.chat_with_tools(messages: messages, tools: tools, model: 'claude-mythos-5', tool_choice: 'required')
    expect(captured[:tool_choice]).to eq(type: 'any')

    %w[claude-mythos-5-1 claude-fable-5-1 claude-opus-5-5 claude-sonnet-5-5].each do |model|
      described_class.chat_with_tools(messages: messages, tools: tools, model: model, tool_choice: 'required')
      expect(captured[:tool_choice]).to eq(type: 'auto'), model
      described_class.chat_with_tools(messages: messages, tools: tools, model: model, tool_choice: { type: 'function', function: { name: 'memory_recall' } })
      expect(captured[:tool_choice]).to eq(type: 'auto'), model
    end

    described_class.chat_with_tools(messages: messages, tools: tools, model: 'claude-mythos-5-1', tool_choice: 'none')
    expect(captured[:tool_choice]).to eq(type: 'none')
  end
end
