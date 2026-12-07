# frozen_string_literal: true

require 'spec_helper'

describe PWN::AI::Providers::Grok do
  it 'should display information for authors' do
    authors_response = PWN::AI::Providers::Grok
    expect(authors_response).to respond_to :authors
  end

  it 'should display information for existing help method' do
    help_response = PWN::AI::Providers::Grok
    expect(help_response).to respond_to :help
  end

  it 'loads one priced model without listing the catalog' do
    allow(described_class).to receive(:grok_rest_call).and_return('{"id":"grok-4.7","prompt_text_token_price":20000,"completion_text_token_price":60000}')
    row = described_class.get_model(name: 'grok-4.7')
    expect(row[:id]).to eq('grok-4.7')
    expect(described_class).to have_received(:grok_rest_call).once
    expect { described_class.get_model(name: ' ') }.to raise_error(RuntimeError, /Model name is required/)
  end

  it 'chat_with_tools sanitizes messages via Loop.openai_wire_messages' do
    src = File.read(described_class.method(:chat_with_tools).source_location.first)
    expect(src).to match(/openai_wire_messages/)
  end

  describe 'hosted retrieval on a conversational turn' do
    include_context 'pwn tmp sandbox'

    let(:sid) { PWN::AI::Sessions.create[:id] }
    let(:request) { 'What does the current public bulletin say? Answer here in chat.' }

    before do
      PWN::Config::Env[:ai][:active] = :grok
      PWN::Config::Env[:ai][:providers][:grok] = { model: 'fixture-model', system_role_content: 'Original role.', server_tools: %w[web_search code_interpreter] }
      expect(PWN::AI::Agent::Dispatch).not_to receive(:call)
    end

    it 'describes only the lookup on the wire and delivers its public output items' do
      expect(described_class).to receive(:grok_rest_call).once do |call|
        expect(call[:rest_call]).to eq('responses')
        body = call.fetch(:http_body)
        expect(body.fetch(:tools)).to eq([{ type: 'web_search' }])
        expect(body.fetch(:input).first.fetch(:content)).to start_with('Original role.')
        system = body.fetch(:input).filter_map { |row| row[:content] if row[:role] == 'system' }.join("\n")
        expect(system).to include('Original role.', 'web_search')
        expect(system).not_to include('No tools on this turn', 'code_interpreter')
        JSON.generate(output: [
                        { type: 'reasoning', summary: [{ text: 'private' }] },
                        { type: 'web_search_call', status: 'completed' },
                        { type: 'message', role: 'assistant', status: 'completed', content: [
                          { type: 'output_text', text: 'Public ' }, { type: 'output_text', text: 'reply.' }
                        ] }
                      ])
      end

      expect(PWN::AI::Agent::Loop.run(request: request, session_id: sid)).to eq('Public reply.')
      expect(PWN::AI::Sessions.load(session_id: sid).last).to include(role: 'assistant', content: 'Public reply.')
    end

    it 'describes a missing source without offering one when the operator disables tools' do
      expect(described_class).to receive(:grok_rest_call).once do |call|
        expect(call[:rest_call]).to eq('chat/completions')
        body = call.fetch(:http_body)
        expect(body).not_to have_key(:tools)
        system = body.fetch(:messages).filter_map { |row| row[:content] if row[:role] == 'system' }.join("\n")
        expect(system).to include('No online source')
        expect(system).not_to include('web_search')
        reply = { pwn_turn: 'partial', text: 'Please supply the source text.', remaining: 'source' }
        JSON.generate(choices: [{ message: { role: 'assistant', content: JSON.generate(reply) } }])
      end

      outcome = nil
      text = PWN::AI::Agent::Loop.run(request: request, session_id: sid, enabled_toolsets: [], on_outcome: ->(row) { outcome = row })
      expect(text).to eq('Please supply the source text.')
      expect(outcome).to include(status: 'incomplete', goal_status: 'partial')
    end

    it 'does not accept unfinished hosted output as a public answer' do
      expect(described_class).to receive(:grok_rest_call).once.and_return(JSON.generate(status: 'incomplete', output_text: 'unfinished fixture'))
      expect do
        described_class.chat_with_tools(messages: [{ role: 'user', content: request }], server_tools: ['web_search'])
      end.to raise_error(RuntimeError, /hosted response did not complete/)
    end

    it 'does not stringify internal output when a hosted response has no public text' do
      raw = JSON.generate(output_text: { metadata: 'private' }, output: [{ type: 'reasoning', content: [{ text: 'private' }] }])
      expect(described_class).to receive(:grok_rest_call).once.and_return(raw)
      expect do
        described_class.chat_with_tools(messages: [{ role: 'user', content: request }], server_tools: ['web_search'])
      end.to raise_error(RuntimeError, /no public assistant text/)
    end

    it 'honors disabled tools from configuration on a direct Loop.run call' do
      @agent_cfg[:toolsets] = []
      expect(described_class).to receive(:grok_rest_call).once do |call|
        expect(call[:rest_call]).to eq('chat/completions')
        expect(call.fetch(:http_body).keys & %i[tools tool_choice]).to be_empty
        JSON.generate(choices: [{ message: { role: 'assistant', content: 'Please share the bulletin.' } }])
      end
      expect(PWN::AI::Agent::Loop.run(request: request, session_id: sid)).to eq('Please share the bulletin.')
    end
  end

  describe '.chat_with_tools HTTP failures' do
    let(:messages) { [{ role: 'user', content: 'hello' }] }
    let(:body) { '{"error":"Invalid schema: tools[0].function.parameters requires properties"}' }
    let(:response) { instance_double(RestClient::Response, code: 400, body: body, to_s: body) }
    let(:error) { RestClient::BadRequest.new(response) }

    before do
      stub_const('PWN::Config::Env', { ai: { providers: { grok: { key: 'test-key', model: 'test-model' } } } })
      allow(PWN::HTTP::TransparentBrowser).to receive(:open).with(browser_type: :rest).and_return(browser: RestClient)
      allow(PWN::AI::Agent::ToolGuard).to receive(:protect_http!)
      allow(PWN::AI::Agent::PromptCache).to receive(:enabled?).and_return(false)
      allow(PWN::Log::TTYSpinner).to receive(:stop)
      allow(RestClient::Request).to receive(:execute).and_raise(error)
    end

    it 'serializes explicit artifact_read branch types from the real registry' do
      tools = PWN::AI::Agent::Registry.definitions(core_only: true)
      allow(RestClient::Request).to receive(:execute).and_return(
        '{"choices":[{"message":{"role":"assistant","content":"hello"}}]}'
      )

      described_class.chat_with_tools(messages: messages, tools: tools)

      expect(RestClient::Request).to have_received(:execute) do |request|
        payload = JSON.parse(request[:payload])
        artifact_read = payload.fetch('tools').find { |tool| tool.dig('function', 'name') == 'artifact_read' }
        expect(artifact_read).not_to be_nil
        branches = artifact_read.fetch('function').fetch('parameters').fetch('anyOf')
        expect(branches).not_to be_empty
        expect(branches).to all(include('type' => 'object'))
      end
    end

    context 'when a model request is forbidden' do
      def denial(fields, effort: 'high', hosted: false, content_type: 'application/json')
        raw = fields.is_a?(String) ? fields : JSON.generate(fields)
        reply = instance_double(RestClient::Response, code: 403, body: raw, headers: { content_type: content_type })
        allow(RestClient::Request).to receive(:execute).and_raise(RestClient::Forbidden.new(reply))
        described_class.chat_with_tools(messages: messages, model: 'grok-4.7', reasoning_effort: effort, server_tools: (['web_search'] if hosted))
        raise 'expected the request to stay forbidden'
      rescue RestClient::Forbidden => e
        expect(e.response).to equal(reply)
        e.message
      end

      it 'distinguishes a model limitation from a subscription restriction' do
        ['The selected model does not support the requested reasoning_effort.', 'Model grok-4.7 does not support parameter reasoning_effort.'].each do |reason|
          text = denial({ error: { message: "#{reason} Check your subscription details." } })
          expect(text).to include('The selected Grok model does not support the "high" reasoning effort.')
          expect(text).not_to include('subscription')
        end
      end

      it 'reads the error parameter, provider message or explicit code without publishing any of them verbatim' do
        reasons = [
          { error: { param: 'reasoning.effort', message: 'Not available on your current plan. Private detail.' } },
          { code: 'permission-denied', error: 'Your subscription tier does not support high reasoning effort. Private detail.' },
          { error: { code: 'reasoning_effort_requires_higher_tier', message: 'Private detail.' } },
          { error: { param: 'reasoning_effort', code: 'subscription_required' } },
          { error: { code: 'insufficient_scope', message: 'This reasoning effort is not available for your subscription.' } },
          { error: 'The high reasoning effort is only available to SuperGrok Heavy subscribers.' }
        ]
        reasons.each do |fields|
          message = denial(fields)
          expect(message).to include('Your current Grok subscription does not include the "high" reasoning effort.')
          expect(message).not_to include('Private detail')
        end
      end

      it 'reports an unsupported effort without guessing who restricted it' do
        message = denial({ error: { code: 'unsupported_reasoning_effort' } })
        expect(message).to include('Grok rejected the "high" reasoning effort without specifying why.')
        expect(message).not_to include('subscription')
        explanation = denial({ error: { code: 'unsupported_reasoning_effort', message: 'Your plan does not allow high reasoning effort.' } })
        expect(explanation).to include('Your current Grok subscription')
      end

      it 'recognizes an explicit plain-text reason and publishes an edge page without inferring a restriction' do
        reason = 'Reasoning effort high is not included in your plan. Private fixture detail.'
        expect(denial(reason, content_type: 'text/plain; charset=utf-8')).to include('Your current Grok subscription')
        page = '<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head><body>Sorry, you have been blocked</body></html>'
        text = denial(page, content_type: 'text/html')
        expect(text).not_to match(/subscription|effort/)
        expect(text).to include('HTTP 403', 'edge', 'Provider said: HTML page: Attention Required! | Cloudflare')
      end

      it 'names the serialized level even when it differs from the input option' do
        message = denial({ error: { param: 'reasoning_effort', message: 'Your plan does not include this setting.' } }, effort: 'none')
        expect(message).to include('Your current Grok subscription does not include the "low" reasoning effort.')
        expect(RestClient::Request).to have_received(:execute).once do |call|
          expect(JSON.parse(call.fetch(:payload)).fetch('reasoning_effort')).to eq('low')
        end
      end

      it 'does not infer an effort restriction from unrelated, ambiguous, or unreadable errors' do
        unrelated = [
          { error: { message: 'Your subscription does not include this model. Request contained reasoning_effort=high.' } },
          { error: { message: 'Your plan supports high reasoning effort. Access to this endpoint is denied.' } },
          { error: { param: 'model', message: 'Not available on your current plan.' } },
          { error: { message: 'Reasoning effort low is unavailable on this plan.' } },
          { error: { code: 'model_not_found', message: 'Reasoning effort high is not supported on your plan.' } },
          { error: { message: 'Your plan does not support reasoning effort reporting.' } },
          { error: { code: 'insufficient_quota', message: 'Private detail.' } },
          '{invalid', "\xff".b, JSON.generate(message: 'x' * 20_000)
        ]
        unrelated.each do |fields|
          text = denial(fields)
          expect(text).to start_with('Grok denied the request (HTTP 403, ')
          expect(text).not_to match(/Your current Grok subscription|The selected Grok model|Grok rejected the/)
        end
        # The provider's own explanation is published so the operator and the
        # RN log see WHY: an unexplained 403 was undiagnosable before.
        expect(denial({ error: { code: 'insufficient_quota', message: 'Credits exhausted.' } })).to include('quota', 'Provider said: insufficient_quota: Credits exhausted.')
        expect(denial({ error: { code: 'content_policy_violation', message: 'Request rejected by policy.' } })).to include('policy', 'Provider said: content_policy_violation: Request rejected by policy.')
        expect(denial('')).to eq('Grok denied the request (HTTP 403, access). Check access to the selected model and endpoint.')
      end

      it 'does not blame a configured effort on a hosted request that omitted it' do
        message = denial({ error: 'Reasoning effort high is not available on your current subscription.' }, hosted: true)
        expect(message).to include('HTTP 403', 'Provider said: Reasoning effort high is not available on your current subscription.')
        expect(message).not_to match(/Your current Grok subscription|The selected Grok model|Grok rejected the/)
        expect(RestClient::Request).to have_received(:execute).once do |call|
          expect(call.fetch(:url)).to end_with('/responses')
          expect(JSON.parse(call.fetch(:payload)).keys).not_to include('reasoning', 'reasoning_effort')
        end
      end
    end

    context 'when rate limits exhaust the retry budget' do
      let(:body) { '{"error":"rate limit exceeded"}' }
      let(:response) { instance_double(RestClient::Response, code: 429, body: body, to_s: body, headers: { retry_after: '2' }) }
      let(:error) { RestClient::TooManyRequests.new(response) }

      it 'raises the HTTP error after five attempts and four Retry-After waits' do
        allow(described_class).to receive(:rand).with(0.3..5.0).and_return(0.5)
        allow(described_class).to receive(:sleep)
        allow(PWN::AI::HttpRetry).to receive(:report_event)

        expect do
          described_class.chat_with_tools(messages: messages)
        end.to raise_error(RestClient::TooManyRequests) { |raised|
          expect(raised.message).to include('HTTP 429', body)
        }
        expect(RestClient::Request).to have_received(:execute).exactly(5).times
        expect(described_class).to have_received(:sleep).with(2.5).exactly(4).times
      end
    end

    context 'when the request times out' do
      let(:error) { RestClient::Exceptions::ReadTimeout.new }

      it 'preserves the default five attempts and nil on exhaustion' do
        allow(PWN::AI::HttpRetry).to receive(:report_event)
        expect(described_class.chat_with_tools(messages: messages)).to be_nil
        expect(RestClient::Request).to have_received(:execute).with(hash_including(timeout: 180)).exactly(5).times
      end

      it 'keeps quiet sidecars single-shot and silent' do
        expect(PWN::AI::HttpRetry).not_to receive(:report_event)
        expect(described_class.chat_with_tools(messages: messages, quiet: true)).to be_nil
        expect(RestClient::Request).to have_received(:execute).once
      end

      it 'keeps short timeouts single-shot' do
        allow(PWN::AI::HttpRetry).to receive(:report_event)
        expect(described_class.chat_with_tools(messages: messages, timeout: 10)).to be_nil
        expect(RestClient::Request).to have_received(:execute).with(hash_including(timeout: 10)).once
      end

      it 'returns the successful response after a transient timeout' do
        calls = 0
        allow(RestClient::Request).to receive(:execute) do
          calls += 1
          raise error if calls == 1

          '{"choices":[{"message":{"role":"assistant","content":"hello"}}]}'
        end
        allow(PWN::AI::HttpRetry).to receive(:report_event)
        result = described_class.chat_with_tools(messages: messages)
        expect(result.dig(:assistant_message, :content)).to eq('hello')
        expect(RestClient::Request).to have_received(:execute).twice
      end
    end

    [false, true].each do |quiet|
      it "propagates actionable schema errors without printing (quiet=#{quiet})" do
        expect do
          expect do
            described_class.chat_with_tools(messages: messages, quiet: quiet)
          end.to raise_error(RestClient::BadRequest) { |raised|
            expect(raised.response).to equal(response)
            expect(raised.message).to include('Grok', 'HTTP 400', 'chat/completions', body)
          }
        end.not_to output.to_stdout
        expect(RestClient::Request).to have_received(:execute).once
        expect(PWN::Log::TTYSpinner).to have_received(:stop)
      end
    end
  end

  it 'does not expose get_plan_usage' do
    expect(described_class).not_to respond_to(:get_plan_usage)
  end

  it 'grok_rest_call swallows ReadTimeout quietly without ERROR: print' do
    src = File.read(described_class.method(:chat_with_tools).source_location.first)
    expect(src).to match(/RestClient::Exceptions::Timeout/)
    expect(src).to match(/quiet: opts\[:quiet\]/)
    expect(src).to include('Timed out reading data from server')
    timeout_rescue = src[/rescue RestClient::Exceptions::Timeout.*?rescue RestClient::ExceptionWithResponse/m]
    expect(timeout_rescue).not_to match(/puts "ERROR:/)
    expect(timeout_rescue).to match(/opts\[:quiet\]/)
  end

  it 'chat_with_tools honors PromptCache when prompt_cache is on' do
    src = File.read(described_class.method(:chat_with_tools).source_location.first)
    expect(src).to include('PromptCache.openai_messages')
    expect(src).to include('x-grok-conv-id')
    expect(src).to include('enabled?(engine: :grok)')
  end

  it 'grok_rest_call stops the spinner via TTYSpinner (joins worker after response)' do
    src = File.read(described_class.method(:chat_with_tools).source_location.first)
    expect(src).to include('PWN::Log::TTYSpinner.start')
    expect(src).to include('PWN::Log::TTYSpinner.stop(spin: spin)')
    expect(src).not_to match(/spin\.stop if spinner/)
  end

  it 'does not nil+ on 429 without Retry-After and does not retry 429 forever' do
    src = File.read(described_class.method(:chat_with_tools).source_location.first)
    expect(src).not_to match(/headers\[:retry_after\]&.to_i\s*\|\|=/)
    expect(src).to match(/HttpRetry\.retry_after_s|headers\[:retry_after\]\.to_i/)
    expect(src).to match(/HttpRetry\.max_attempts|max_attempts/)
  end

  it 'defaults chat REST timeout to 180s and retries ReadTimeout up to 5 times' do
    src = File.read(described_class.method(:chat_with_tools).source_location.first)
    expect(src).to match(/HttpRetry|timeout \|\|= 180/)
    expect(src).not_to match(/timeout \|\|= 900/)
    expect(src).to match(/HttpRetry\.max_attempts|max_attempts/)
    inner = src[/retry_count = 0.*?rescue RestClient::Exceptions::Timeout/m]
    expect(inner).to include('TooManyRequests')
    expect(inner).to include('Exceptions::Timeout')
  end

  it 'tees grok timeout/429 warnings into the debug request log' do
    src = File.read(described_class.method(:chat_with_tools).source_location.first)
    expect(src).to match(/HttpRetry\.report_event|Log\.progress/)
  end
end

RSpec.shared_context 'offline Grok OAuth transport' do
  let(:engine) { { oauth: {} } }
  let(:device) do
    { device_code: 'fixture-device', user_code: 'FIXT-CODE', verification_uri: 'https://verify.invalid/device', expires_in: 60 }
  end
  let(:grant) { { access_token: 'fixture-access', refresh_token: 'fixture-refresh', expires_in: 3600 } }
  let(:catalog) { { data: [{ id: 'fixture-model' }] } }

  around do |example|
    out = $stdout
    err = $stderr
    $stdout = StringIO.new
    $stderr = StringIO.new
    example.run
  ensure
    $stdout = out
    $stderr = err
  end

  # Exercise RestClient's real form encoding, response codes and redirect handling;
  # replace only the socket boundary. An extra poll cannot block or hit the network.
  before do
    stub_const('PWN::Config::Env', { ai: { providers: { grok: engine } } })
    allow(Netrc).to receive(:read).and_return(Hash.new { %w[fixture-user fixture-password] })
    allow(PWN::HTTP::TransparentBrowser).to receive(:open).with(browser_type: :rest).and_return(browser: RestClient)
    allow(PWN::AI::Agent::ToolGuard).to receive(:protect_http!)
    allow(described_class).to receive(:persist_oauth_to_vault).and_return(false)
    allow(PWN::Auth::Prompt).to receive(:mask_password).and_raise(RSpec::Expectations::ExpectationNotMetError, 'Unexpected API key prompt')
    @now = 0
    @wire = []
    @replies = []
    allow(described_class).to receive(:sleep) { |seconds| @now += seconds }
    allow(Time).to receive(:now) { Time.at(1_700_000_000 + @now) }
    allow(Process).to receive(:clock_gettime).and_call_original
    allow(Process).to receive(:clock_gettime).with(Process::CLOCK_MONOTONIC) { @now }
    allow($stdin).to receive(:tty?).and_return(true)
    allow($stdout).to receive(:tty?).and_return(true)
    allow_any_instance_of(Net::HTTP).to receive(:start) { |http, &block| block.call(http) }
    allow_any_instance_of(Net::HTTP).to receive(:request) do |http, req, body = nil, &block|
      form = req.body_stream ? req.body_stream.read : (body || req.body)
      @wire << { method: req.method, host: http.address, port: http.port, path: req.path, tls: http.use_ssl?, peer: http.verify_mode,
                 form: URI.decode_www_form(form.to_s).to_h, auth: req['Authorization'], at: @now, timeout: http.read_timeout }
      raise RSpec::Expectations::ExpectationNotMetError, 'Unexpected HTTP request (fixture exhausted)' if @replies.empty?

      status, fields, headers, elapsed = @replies.shift
      @now += elapsed
      fields = fields.call if fields.is_a?(Proc)
      raise fields if fields.is_a?(StandardError)

      content = fields.is_a?(String) ? fields : JSON.generate(fields)
      io = Net::BufferedIO.new(StringIO.new("HTTP/1.1 #{status} Fixture\r\n#{headers}Content-Length: #{content.bytesize}\r\n\r\n#{content}"))
      response = Net::HTTPResponse.read_new(io)
      response.reading_body(io, true) { block.call(response) }
      response
    end
  end

  def reply(fields, status: 200, headers: '', elapsed: 0)
    @replies << [status, fields, headers, elapsed]
  end

  # Only the merge callback runs; no vault or sidecar is opened.
  def expect_vault_update(oauth)
    path = File.join(@pwn_spec_backup_root, 'synthetic-vault')
    PWN::Config::Env[:driver_opts] = { pwn_env_path: path }
    allow(File).to receive(:exist?).and_call_original
    allow(File).to receive(:exist?).with(path).and_return(true)
    allow(described_class).to receive(:persist_oauth_to_vault).and_call_original
    expect(PWN::Vault).to receive(:update).with(file: path, decryptor_file: "#{path}.decryptor").and_yield({ ai: { providers: { grok: { oauth: oauth } } } })
  end
end

RSpec.describe PWN::AI::Providers::Grok, 'operator OAuth grant registrations' do
  include_context 'offline Grok OAuth transport'

  let(:registration) { { token_uri: 'https://identity.invalid:8443/oauth/token?tenant=one', client_id: 'fixture-client' } }

  [%i[refresh default], %i[enrollment default], %i[refresh same]].each do |flow, destination|
    it "preserves a replacement grant on the #{destination} registration during catalog #{flow}" do
      original = flow == :refresh ? { refresh_token: 'prior-refresh' } : { enroll: true }
      live = engine[:oauth] = registration.merge(original)
      engine[:key] = 'unused-key'
      replacement = { bearer_token: 'replacement-access', refresh_token: 'replacement-refresh', non_interactive: true }
      replacement.merge!(registration) if destination == :same
      reply(device) if flow == :enrollment
      reply(lambda {
        live.replace(replacement)
        grant
      })
      reply(catalog)

      expect { described_class.get_models(non_interactive: flow == :refresh) }.to raise_error(ArgumentError, /registration|credentials changed/i)
      paths = flow == :refresh ? [] : ['/oauth2/device/code']
      expect(@wire.map { |r| r[:path] }).to eq(paths + ['/oauth/token?tenant=one'])
      expect(@wire.last).to include(method: 'POST', host: 'identity.invalid', form: include('client_id' => registration[:client_id]))
      expect(live).to eq(replacement)
      expect(described_class).not_to have_received(:persist_oauth_to_vault)

      expect(described_class.get_models(non_interactive: true)).to eq(catalog[:data])
      expect(@wire.last).to include(method: 'GET', path: '/v1/models', auth: 'Bearer replacement-access')
    end
  end

  it 'keeps an unrelated settings change while publishing a matching catalog rotation' do
    live = engine[:oauth] = registration.merge(refresh_token: 'prior-refresh')
    reply(lambda {
      live[:non_interactive] = true
      grant
    })
    reply(catalog)
    expect(described_class.get_models(non_interactive: true)).to eq(catalog[:data])
    expect(live).to include(non_interactive: true, grant_registration: registration, refresh_token: grant[:refresh_token])
    expect(@wire.map { |r| r[:method] }).to eq(%w[POST GET])
    expect(described_class).to have_received(:persist_oauth_to_vault).once
  end

  it 'caches the approved registration on first enrollment and uses it for the next rotation' do
    engine[:oauth] = { token_uri: 'optional - token endpoint', non_interactive: false }
    saved = { client_id: 'optional - client' }
    expect_vault_update(saved)
    opts = registration.merge(scope: 'fixture-scope')
    reply(device)
    reply(grant)
    expect(described_class.obtain_oauth_bearer_token(opts)).to eq(grant[:access_token])
    [opts, engine[:oauth], saved].each do |cache|
      expect(cache).to include(registration.merge(scope: 'fixture-scope', grant_registration: registration, refresh_token: grant[:refresh_token]))
    end
    # Load only the captured persistent fields, without opening a vault.
    engine[:oauth] = saved.merge(expires_at: 1)
    allow(described_class).to receive(:persist_oauth_to_vault).and_return(false)
    reply(grant.merge(refresh_token: 'fixture-rotation'))
    reply(catalog)
    expect(described_class.get_models(non_interactive: true)).to eq(catalog[:data])
    expect(@wire.fetch(2)).to include(method: 'POST', host: 'identity.invalid', port: 8443, path: '/oauth/token?tenant=one',
                                      form: include('client_id' => registration[:client_id], 'refresh_token' => grant[:refresh_token]))
    expect(engine[:oauth]).to include(registration.merge(grant_registration: registration, refresh_token: 'fixture-rotation'))
  end

  it 'does not send a saved refresh under a conflicting registration or try another credential' do
    engine.merge!(key: 'fixture-key', oauth: registration.dup)
    reply(device)
    reply(grant)
    described_class.obtain_oauth_bearer_token
    approved = engine[:oauth].merge(expires_at: 1)
    expect(RestClient::Request).not_to receive(:execute)
    [{ client_id: 'other-client' }, { token_uri: 'https://identity.invalid:8443/oauth/other?tenant=one' },
     { token_uri: 'https://identity.invalid:8443/oauth/token?tenant=two' }, { token_uri: 'https://identity.invalid/oauth/token?tenant=one' }].each do |change|
      engine[:oauth] = approved.dup
      expect { described_class.refresh_oauth_bearer_token(change.merge(refresh_token: grant[:refresh_token])) }.to raise_error(ArgumentError, /registration/)
      engine[:oauth].merge!(change)
      expect { described_class.get_models(non_interactive: true) }.to raise_error(ArgumentError, /registration/)
      expect(engine[:oauth]).to eq(approved.merge(change))
      engine[:oauth].delete(:expires_at)
      expect { described_class.get_models(non_interactive: true) }.to raise_error(ArgumentError, /registration/)
    end
    expect(@wire.length).to eq(2)
    expect(described_class).to have_received(:persist_oauth_to_vault).once
  end

  it 'will not use a refresh already saved in the live configuration at a different request-runtime registration' do
    previous = Thread.current[:pwn_request_runtime]
    runtime = double('synthetic request configuration')
    allow(runtime).to receive(:provider_config).with(:grok).and_return(oauth: registration)
    Thread.current[:pwn_request_runtime] = runtime
    engine[:oauth] = registration.merge(client_id: 'live-client', refresh_token: 'live-refresh')
    expect(RestClient::Request).not_to receive(:execute)
    expect { described_class.refresh_oauth_bearer_token(refresh_token: 'live-refresh') }.to raise_error(ArgumentError, /registration/)
    expect(@wire).to be_empty
    expect(described_class).not_to have_received(:persist_oauth_to_vault)
  ensure
    Thread.current[:pwn_request_runtime] = previous
  end

  it 'returns an independent grant to the caller without changing a different runtime or vault registration' do
    previous = Thread.current[:pwn_request_runtime]
    runtime = double('synthetic request configuration')
    live = registration.merge(client_id: 'runtime-client', refresh_token: 'runtime-refresh')
    saved = registration.merge(token_uri: 'https://identity.invalid:8443/other/token?tenant=one', refresh_token: 'vault-refresh')
    original_live = live.dup
    original_saved = saved.dup
    allow(runtime).to receive(:provider_config).with(:grok) { { oauth: live.dup } }
    expect(runtime).not_to receive(:update_provider_oauth)
    Thread.current[:pwn_request_runtime] = runtime
    expect_vault_update(saved)
    opts = registration.merge(refresh_token: 'caller-refresh')
    reply(grant)
    expect(described_class.refresh_oauth_bearer_token(opts)).to eq(grant[:access_token])
    expect(opts).to include(registration.merge(refresh_token: grant[:refresh_token], grant_registration: registration))
    expect(runtime.provider_config(:grok)[:oauth]).to eq(original_live)
    expect(saved).to eq(original_saved)
    expect(engine[:oauth]).to be_empty
  ensure
    Thread.current[:pwn_request_runtime] = previous
  end
end

RSpec.describe PWN::AI::Providers::Grok, 'operator OAuth grants' do
  include_context 'offline Grok OAuth transport'

  it 'sends no ambient Basic authorization on device, poll or refresh POSTs' do
    reply(device)
    2.times { reply(grant) }
    described_class.obtain_oauth_bearer_token
    described_class.refresh_oauth_bearer_token(refresh_token: grant.fetch(:refresh_token))

    expect(@wire.map { |r| [r[:method], r[:path]] }).to eq([['POST', '/oauth2/device/code'], ['POST', '/oauth2/token'], ['POST', '/oauth2/token']])
    expect(@wire.select { |r| r[:auth] }.map { |r| r[:path] }).to be_empty
  end

  %i[copy timeout].each do |input|
    it "keeps a device grant in the request runtime without replacing its settings or printing tokens (#{input})" do
      previous = Thread.current[:pwn_request_runtime]
      runtime = double('synthetic request configuration')
      settings = { client_id: 'runtime-client', token_uri: 'https://runtime.invalid/token' }
      stored = settings.merge(refresh_token: 'dead-refresh', bearer_token: 'expired-bearer')
      allow(runtime).to receive(:provider_config).with(:grok) { { oauth: stored.dup } }
      expect(runtime).to receive(:update_provider_oauth).with(:grok, kind_of(Hash)) { |_key, oauth| stored = oauth.dup }
      Thread.current[:pwn_request_runtime] = runtime
      opts = input == :copy ? runtime.provider_config(:grok)[:oauth] : { timeout: 12 }
      original = opts.dup
      reply(device)
      reply(grant)
      expect(described_class.obtain_oauth_bearer_token(opts)).to eq('fixture-access')
      issued = settings.merge(grant_registration: settings, scope: described_class::XAI_OAUTH_SCOPE, bearer_token: 'fixture-access', refresh_token: 'fixture-refresh', expires_at: Time.now.to_i + 3600)
      expect(opts).to eq(original.merge(issued))
      expect(runtime.provider_config(:grok)[:oauth]).to eq(settings.merge(issued))
      expect(engine[:oauth]).to be_empty
      expect($stdout.string).not_to include('fixture-access', 'fixture-refresh', 'dead-refresh')
      expect($stdout.string).to include('session only')
      expect(described_class).to have_received(:persist_oauth_to_vault).once
    ensure
      Thread.current[:pwn_request_runtime] = previous
    end
  end

  [[:device_code, nil], [:device_code, '  '], [:user_code, nil], [:user_code, "CODE\e[0m"],
   [:verification_uri, nil], [:verification_uri, 'https:///no-host'], [:verification_uri_complete, false], [:verification_uri_complete, 'http://verify.invalid'],
   [:expires_in, nil], [:expires_in, '1 day'], [:expires_in, 0], [:interval, -1], [:interval, '0']].each do |key, bad|
    it "rejects an incomplete device response (#{key}=#{bad.inspect}) before displaying instructions or polling" do
      reply(bad.nil? ? device.except(key) : device.merge(key => bad))
      reply(grant)
      expect { described_class.obtain_oauth_bearer_token }.to raise_error(RuntimeError, /device.*response/i)
      expect(@wire.map { |r| r[:path] }).to eq(['/oauth2/device/code'])
      expect($stdout.string).to be_empty
      expect(described_class).not_to have_received(:persist_oauth_to_vault)
    end
  end

  it 'waits the default interval and retains a slow_down increase across later pending responses' do
    reply(device)
    %w[authorization_pending slow_down authorization_pending].each { |code| reply({ error: code }, status: 400) }
    reply(grant)
    opts = { client_id: 'fixture-client', scope: 'fixture-scope' }
    expect(described_class.obtain_oauth_bearer_token(opts)).to eq('fixture-access')
    expect(@wire.map { |r| r[:at] }).to eq([0, 5, 10, 20, 30])
    expect(@wire).to all(include(method: 'POST', tls: true, peer: OpenSSL::SSL::VERIFY_PEER, auth: nil))
    expect(@wire.first).to include(host: 'auth.x.ai', path: '/oauth2/device/code', form: { 'client_id' => 'fixture-client', 'scope' => 'fixture-scope' })
    expect(@wire.drop(1)).to all(include(path: '/oauth2/token', form: { 'client_id' => 'fixture-client', 'device_code' => 'fixture-device',
                                                                        'grant_type' => 'urn:ietf:params:oauth:grant-type:device_code' }))
    expect(opts).to include(bearer_token: 'fixture-access', refresh_token: 'fixture-refresh', expires_at: Time.now.to_i + 3600)
    expect($stdout.string).to include('https://verify.invalid/device', 'FIXT-CODE')
    expect($stdout.string).not_to match(/fixture-(?:access|refresh|device)/)
  end

  it 'bounds repeated slow_down by the operator deadline without a late poll' do
    reply(device.merge(interval: 2))
    2.times { reply({ error: 'slow_down' }, status: 400) }
    reply(grant)
    expect { described_class.obtain_oauth_bearer_token(timeout: 12) }.to raise_error(RuntimeError, /timed out/)
    expect(@wire.map { |r| r[:at] }).to eq([0, 2, 9])
    expect(@now).to be <= 12
    expect(described_class).not_to have_received(:persist_oauth_to_vault)
  end

  it 'does not poll at the device deadline even if the operator timeout is longer' do
    reply(device.merge(expires_in: 5))
    reply(grant)
    expect { described_class.obtain_oauth_bearer_token(timeout: 60) }.to raise_error(RuntimeError, /timed out/)
    expect(@wire.length).to eq(1)
  end

  it 'discards a token received after the device lifetime' do
    reply(device.merge(expires_in: 6))
    reply(grant, elapsed: 2)
    expect { described_class.obtain_oauth_bearer_token }.to raise_error(RuntimeError, /timed out/)
    expect(engine[:oauth]).to be_empty
    expect(described_class).not_to have_received(:persist_oauth_to_vault)
  end

  it 'rejects a nonpositive or malformed operator timeout before soliciting a code' do
    [0, '10 seconds', false].each do |timeout|
      expect { described_class.obtain_oauth_bearer_token(timeout: timeout) }.to raise_error(ArgumentError, /timeout/)
    end
    expect(@wire).to be_empty
  end

  it 'includes the device request in the operator time budget and limits each poll to the remaining time' do
    reply(device.merge(interval: 2), elapsed: 4)
    reply({ error: 'authorization_pending' }, status: 400)
    reply(grant)
    expect { described_class.obtain_oauth_bearer_token(timeout: 8) }.to raise_error(RuntimeError, /timed out/)
    expect(@wire.map { |r| [r[:at], r[:timeout]] }).to eq([[0, 8], [6, 2]])
  end

  it 'reports a transport timeout without repeating its private context' do
    allow_any_instance_of(Net::HTTP).to receive(:start).and_raise(Net::OpenTimeout, 'private-fixture')
    expect { described_class.obtain_oauth_bearer_token }.to raise_error(RuntimeError, /timed out/) { |e| expect(e.full_message).not_to include('private-fixture') }
    expect(described_class).not_to have_received(:persist_oauth_to_vault)
  end

  %w[/oauth2/device/code /oauth2/token].each do |path|
    it "interrupts a slow #{path} body even when no individual read times out" do
      # Run Ruby's real Timeout.timeout with a scheduler driven by the fake clock.
      # Each chunk arrives before the socket timeout; only the total timer fires.
      deadline = expiry = nil
      scheduler = double('synthetic deadline scheduler')
      allow(Fiber).to receive(:current_scheduler).and_return(scheduler)
      allow(scheduler).to receive(:timeout_after) do |seconds, error, _message, &block|
        deadline = @now + seconds
        expiry = error
        block.call
      ensure
        deadline = nil
      end
      allow_any_instance_of(Net::HTTPResponse).to receive(:read_body).and_wrap_original do |read, *args, &block|
        if @wire.last[:path] == path
          8.times do
            @now += 1
            raise expiry if deadline && @now >= deadline
          end
          raise RSpec::Expectations::ExpectationNotMetError, 'Slow body was not interrupted by a total deadline'
        end
        read.call(*args, &block)
      end
      reply(device)
      reply(grant) if path == '/oauth2/token'
      expect { described_class.obtain_oauth_bearer_token(timeout: 8) }.to raise_error(RuntimeError, /timed out/)
      expect(@now).to eq(8)
      expect(described_class).not_to have_received(:persist_oauth_to_vault)
    end
  end

  { 'access_denied' => /denied/, 'expired_token' => /expired/ }.each do |code, message|
    it "stops polling immediately on #{code} without repeating provider prose" do
      reply(device)
      reply({ error: code, error_description: 'private-fixture' }, status: 400)
      expect { described_class.obtain_oauth_bearer_token }.to raise_error(RuntimeError, message) { |e| expect(e.full_message).not_to include('private-fixture') }
      expect(@wire.map { |r| r[:path] }).to eq(%w[/oauth2/device/code /oauth2/token])
      expect(engine[:oauth]).to be_empty
      expect(described_class).not_to have_received(:persist_oauth_to_vault)
    end
  end

  [[:device, 400, { error: 'private-fixture', error_description: 'private-fixture' }], [:device, 200, '{private-fixture'],
   [:poll, 400, { access_token: 'private-fixture' }], [:poll, 200, { error: nil, access_token: 'private-fixture' }],
   [:poll, 403, '{private-fixture'], [:poll, 500, { error: 'authorization_pending' }],
   [:poll, 400, { error: 'private-fixture' }], [:poll, 200, ['private-fixture']],
   [:refresh, 401, { access_token: 'private-fixture' }], [:refresh, 200, '{private-fixture']].each do |stage, status, fields|
    it "rejects malformed or failed #{stage} replies (HTTP #{status}, #{fields.class}) without leaking or saving them" do
      reply(device) if stage == :poll
      reply(fields, status: status)
      opts = { refresh_token: 'fixture-previous' }
      expect do
        if stage == :refresh
          described_class.refresh_oauth_bearer_token(opts)
        else
          described_class.obtain_oauth_bearer_token(opts)
        end
      end.to raise_error(RuntimeError, /xAI OAuth.*HTTP #{status}/i) { |e| expect(e.full_message).not_to include('private-fixture') }
      expect(opts).to eq(refresh_token: 'fixture-previous')
      expect(engine[:oauth]).to be_empty
      expect($stdout.string + $stderr.string).not_to include('private-fixture')
      expect(described_class).not_to have_received(:persist_oauth_to_vault)
    end
  end

  %i[refresh enroll].each do |stage|
    it "validates the entire #{stage} grant before changing any credentials" do
      opts = { refresh_token: 'fixture-previous', bearer_token: 'fixture-before', expires_at: 123 }
      before_grant = opts.dup
      expired = "fixture.#{Base64.urlsafe_encode64(JSON.generate(exp: Time.now.to_i - 1), padding: false)}.sig"
      [grant.except(:access_token), grant.merge(access_token: ''), grant.merge(access_token: '  '),
       grant.merge(access_token: {}), grant.merge(access_token: "value\r\nextra"), grant.merge(refresh_token: ''), grant.merge(refresh_token: 'required'),
       grant.merge(expires_in: '123invalid'), grant.merge(token_type: 'not-bearer'), grant.merge(access_token: expired)].each do |bad_grant|
        reply(device) if stage == :enroll
        reply(bad_grant)
        expect do
          stage == :refresh ? described_class.refresh_oauth_bearer_token(opts) : described_class.obtain_oauth_bearer_token(opts)
        end.to raise_error(RuntimeError, /xAI OAuth.*token/i)
        expect(opts).to eq(before_grant)
      end
      expect(engine[:oauth]).to be_empty
      expect(described_class).not_to have_received(:persist_oauth_to_vault)
    end
  end

  it 'refreshes over a configured HTTPS endpoint and preserves an omitted rotation' do
    stored = { client_id: 'stored-client', token_uri: 'https://stored.invalid/token' }
    engine[:oauth] = stored.dup
    opts = { refresh_token: 'fixture-previous', token_uri: 'https://id.invalid/token', client_id: 'fixture-client' }
    route = opts.slice(:token_uri, :client_id)
    reply(grant.except(:refresh_token).merge(token_type: 'Bearer'))
    expect(described_class.refresh_oauth_bearer_token(opts)).to eq('fixture-access')
    expect(@wire).to contain_exactly(include(host: 'id.invalid', path: '/token', method: 'POST', tls: true, peer: OpenSSL::SSL::VERIFY_PEER,
                                             form: { 'grant_type' => 'refresh_token', 'refresh_token' => 'fixture-previous', 'client_id' => 'fixture-client' }))
    expect(opts).to eq(route.merge(grant_registration: route, bearer_token: 'fixture-access', refresh_token: 'fixture-previous', expires_at: Time.now.to_i + 3600))
    expect(engine[:oauth]).to eq(stored)
    expect(described_class).to have_received(:persist_oauth_to_vault).once
  end

  [nil, 'fixture-rotated'].each do |rotation|
    it "sends only the caller's refresh token to the configured endpoint (#{rotation ? 'rotated' : 'not rotated'})" do
      stored = { client_id: 'stored-client', token_uri: 'https://stored.invalid/session', non_interactive: true }
      route = stored.slice(:client_id, :token_uri)
      engine[:oauth] = stored.merge(refresh_token: 'unrelated-session', expires_at: 1)
      saved = route.merge(scope: 'vault-scope', refresh_token: 'unrelated-vault', expires_at: 2)
      expect_vault_update(saved)
      opts = { refresh_token: 'caller-refresh' }
      data = grant.except(:refresh_token, :expires_in)
      data[:refresh_token] = rotation if rotation
      reply(data)

      expect(described_class.refresh_oauth_bearer_token(opts)).to eq('fixture-access')
      expect(@wire).to contain_exactly(include(host: 'stored.invalid', path: '/session', method: 'POST',
                                               form: { 'grant_type' => 'refresh_token', 'client_id' => 'stored-client', 'refresh_token' => 'caller-refresh' }))
      issued = route.merge(grant_registration: route, bearer_token: 'fixture-access', refresh_token: rotation || 'caller-refresh')
      expect(opts).to eq(issued)
      expect(engine[:oauth]).to eq(stored.merge(issued))
      expect(saved).to eq(issued.merge(scope: 'vault-scope'))
    end
  end

  it 'never substitutes a stored refresh token for a missing caller grant' do
    engine[:oauth] = { refresh_token: 'unrelated-session' }
    expect { described_class.refresh_oauth_bearer_token }.to raise_error(ArgumentError, /refresh_token is required/)
    expect(@wire).to be_empty
    expect(described_class).not_to have_received(:persist_oauth_to_vault)
  end

  it 'does not let unset refresh options redirect the supplied token to the default issuer' do
    engine[:oauth] = { client_id: 'stored-client', token_uri: 'https://stored.invalid/session' }
    [nil, ' ', 'optional - HTTPS token endpoint'].each do |unset|
      reply(grant)
      described_class.refresh_oauth_bearer_token(refresh_token: 'caller-refresh', client_id: unset, token_uri: unset)
    end
    expect(@wire.size).to eq(3)
    expect(@wire).to all(include(host: 'stored.invalid', path: '/session', form: include('client_id' => 'stored-client', 'refresh_token' => 'caller-refresh')))
  end

  it 'rejects a malformed stored token endpoint before either direct grant sends a request' do
    engine[:oauth] = { token_uri: 'http://stored.invalid/token' }
    expect { described_class.obtain_oauth_bearer_token(timeout: 12) }.to raise_error(ArgumentError, /HTTPS/)
    expect { described_class.refresh_oauth_bearer_token(refresh_token: 'caller-refresh') }.to raise_error(ArgumentError, /HTTPS/)
    expect(@wire).to be_empty
    expect($stdout.string + $stderr.string).to be_empty
    expect(described_class).not_to have_received(:persist_oauth_to_vault)
  end

  it 'clears the prior account refresh token on a fresh approval that did not issue one' do
    opts = { client_id: 'fixture-client', refresh_token: 'previous-caller', expires_at: 1 }
    engine[:oauth] = opts.merge(refresh_token: 'previous-session')
    saved = opts.merge(refresh_token: 'previous-vault')
    expect_vault_update(saved)
    reply(device)
    reply(grant.except(:refresh_token, :expires_in))
    expect(described_class.obtain_oauth_bearer_token(opts)).to eq('fixture-access')
    route = { client_id: 'fixture-client', token_uri: described_class::XAI_OAUTH_TOKEN_URI }
    [opts, engine[:oauth], saved].each do |scope|
      expect(scope).to eq(route.merge(grant_registration: route, scope: described_class::XAI_OAUTH_SCOPE, bearer_token: 'fixture-access'))
    end
    expect($stdout.string).to match(/no refresh token.*enroll again/i)
    expect($stdout.string).not_to match(/refresh automatically|previous-|fixture-access/)
  end

  it 'attributes account access to the provider rather than a particular paid plan' do
    reply(device)
    reply(grant)
    described_class.obtain_oauth_bearer_token
    expect($stdout.string).to match(/xAI (?:decides|determines)/)
    expect($stdout.string).not_to match(/subscription.*required/i)
  end

  %i[refresh enroll models].each do |stage|
    it "rejects unsafe or malformed #{stage} endpoints before sending any HTTP" do
      ['http://issuer.invalid/path', '/relative', 'https:///no-host', 'https://private-fixture@issuer.invalid/path', "https://issuer.invalid/\n"].each do |uri|
        opts = { refresh_token: 'fixture-previous', token_uri: uri }
        expect do
          case stage
          when :refresh then described_class.refresh_oauth_bearer_token(opts)
          when :enroll then described_class.obtain_oauth_bearer_token(opts)
          when :models
            engine.merge!(base_uri: uri, oauth: opts)
            described_class.get_models
          end
        end.to raise_error(ArgumentError, /HTTPS/) { |e| expect(e.full_message).not_to include('private-fixture') }
      end
      expect(@wire).to be_empty
    end
  end

  it 'does not redirect a credentialed model list or disclose its error body' do
    engine.merge!(key: 'fixture-key', base_uri: 'https://models.invalid/v1')
    reply('private-fixture', status: 302, headers: "Location: http://redirect.invalid/\r\n")
    reply({ data: [] })
    expect { described_class.get_models }.to raise_error(RestClient::ExceptionWithResponse, /HTTP 302/) { |e| expect(e.full_message).not_to include('private-fixture') }
    expect(@wire).to contain_exactly(include(host: 'models.invalid', path: '/v1/models', method: 'GET', auth: 'Bearer fixture-key'))
  end

  it 'does not redirect an OAuth token request or treat the redirect as a grant' do
    reply(grant, status: 303, headers: "Location: http://redirect.invalid/\r\n")
    expect { described_class.refresh_oauth_bearer_token(refresh_token: 'fixture-previous') }.to raise_error(RuntimeError, /HTTP 303/)
    expect(@wire).to contain_exactly(include(host: 'auth.x.ai', path: '/oauth2/token'))
  end

  it 'rejects malformed grant inputs without encoding them into a form' do
    [false, ['private-fixture'], { refresh_token: {} }, { refresh_token: 'fixture-token', client_id: ['private-fixture'] }].each do |opts|
      expect { described_class.refresh_oauth_bearer_token(opts) }.to raise_error(ArgumentError, /OAuth/i)
    end
    [{ client_id: ['private-fixture'] }, { scope: "fixture\r\nprivate-fixture" }].each do |opts|
      expect { described_class.obtain_oauth_bearer_token(opts) }.to raise_error(ArgumentError, /OAuth/i)
    end
    expect(@wire).to be_empty
  end
end

RSpec.describe PWN::AI::Providers::Grok, 'operator OAuth credentials on model listing' do
  include_context 'offline Grok OAuth transport'

  [['quiet mode', { quiet: true, timeout: 90 }, [90]], ['a short timeout', { timeout: 10 }, [10]],
   ['the default retry budget', {}, Array.new(5, 180)]].each do |label, opts, timeouts|
    it "reports a sanitized catalog timeout using #{label}", :aggregate_failures do
      engine.merge!(oauth: { bearer_token: 'fixture-cached' }, key: 'fixture-key')
      5.times { reply(Net::ReadTimeout.new('private-fixture')) }

      expect { described_class.get_models(opts.merge(non_interactive: true)) }.to raise_error(Timeout::Error, 'Grok model list request timed out.') do |error|
        expect(error.cause).to be_nil
      end
      expect(@wire.map { |r| r[:timeout] }).to eq(timeouts)
      expect(@wire).to all(include(method: 'GET', path: '/v1/models', auth: 'Bearer fixture-cached'))
      notices = $stdout.string + $stderr.string
      expect(notices).not_to include('private-fixture', 'fixture-cached', 'fixture-key')
      expect(notices).to be_empty if opts[:quiet]
    end
  end

  [401, 403, 429].each do |status|
    it "reports only a quiet catalog HTTP #{status} without switching credentials or retrying" do
      engine.merge!(oauth: { bearer_token: 'fixture-cached' }, key: 'fixture-key')
      5.times { reply('private-fixture', status: status) }
      expect { described_class.get_models(quiet: true, non_interactive: true) }.to raise_error(RestClient::ExceptionWithResponse, "Grok model list request failed (HTTP #{status}).") do |error|
        expect(error.full_message).not_to match(/private-fixture|fixture-cached|fixture-key/)
      end
      expect(@wire).to contain_exactly(include(method: 'GET', path: '/v1/models', auth: 'Bearer fixture-cached'))
      expect($stdout.string + $stderr.string).to be_empty
    end
  end

  [nil, false, {}, { client_id: 'fixture-client' }, { enroll: false }].each do |setting|
    it "does not mistake missing credentials for enrollment consent (oauth=#{setting.inspect})" do
      setting.nil? ? engine.delete(:oauth) : engine[:oauth] = setting
      expect(PWN::Auth::Prompt).to receive(:mask_password).once.and_return('fixture-key')
      reply(catalog)
      expect(described_class.get_models).to eq(catalog[:data])
      expect(@wire).to contain_exactly(include(method: 'GET', auth: 'Bearer fixture-key', path: '/v1/models'))
      expect(engine[:oauth]).to equal(setting)
    end
  end

  %i[stdin stdout flag environment].each do |reason|
    it "never solicits a device code or API key when #{reason} is noninteractive" do
      allow($stdin).to receive(:tty?).and_return(false) if reason == :stdin
      allow($stdout).to receive(:tty?).and_return(false) if reason == :stdout
      if reason == :environment
        allow(ENV).to receive(:[]).and_call_original
        allow(ENV).to receive(:[]).with('PWN_NONINTERACTIVE').and_return('1')
      end
      engine[:oauth] = true
      opts = reason == :flag ? { non_interactive: true } : {}
      expect { described_class.get_models(opts) }.to raise_error(ArgumentError, /interactive|credentials/i)
      expect { described_class.obtain_oauth_bearer_token(opts) }.to raise_error(ArgumentError, /interactive/i)
      expect(@wire).to be_empty
      expect($stdout.string + $stderr.string).to be_empty
    end
  end

  it 'refuses direct enrollment if either the configured or supplied interaction flag forbids it' do
    [[false, true], [true, false]].each do |configured, supplied|
      engine[:oauth] = { non_interactive: configured }
      expect { described_class.obtain_oauth_bearer_token(non_interactive: supplied, timeout: 12) }.to raise_error(ArgumentError, /interactive/)
    end
    expect(@wire).to be_empty
    expect($stdout.string + $stderr.string).to be_empty
    expect(described_class).not_to have_received(:persist_oauth_to_vault)
  end

  { 'no arguments' => nil, 'a timeout' => { timeout: 12 }, 'an interaction flag' => { non_interactive: false },
    'unset routing options' => { client_id: nil, token_uri: 'optional - HTTPS token endpoint' }, 'a scope override' => { scope: 'one-call-scope' } }.each do |label, overrides|
    it "uses configured console enrollment settings with #{label}" do
      stored = { client_id: 'console-client', scope: 'console-scope', token_uri: 'https://console.invalid/session', timeout: 30 }
      engine[:oauth] = stored.dup
      opts = overrides&.dup
      reply(device.merge(verification_uri_complete: 'https://verify.invalid/start?code=FIXT-CODE'))
      reply(grant)
      token = opts ? described_class.obtain_oauth_bearer_token(opts) : described_class.obtain_oauth_bearer_token
      expect(token).to eq('fixture-access')
      settings = stored.merge(overrides || {})
      expect(@wire.first).to include(timeout: settings[:timeout], form: { 'client_id' => 'console-client', 'scope' => settings[:scope] })
      expect(@wire.last).to include(host: 'console.invalid', path: '/session', form: include('client_id' => 'console-client'))
      expect($stdout.string).to include('https://verify.invalid/start?code=FIXT-CODE')
      route = stored.slice(:client_id, :token_uri)
      issued = route.merge(grant_registration: route, bearer_token: 'fixture-access', refresh_token: 'fixture-refresh', expires_at: Time.now.to_i + 3600)
      expect(engine[:oauth]).to eq(stored.merge(issued))
      expect(opts).to eq(overrides.merge(issued, scope: settings[:scope])) if opts
    end
  end

  it 'still fills an explicitly passed empty options hash after a valid grant' do
    engine[:oauth] = { client_id: 'console-client' }
    opts = {}
    reply(device)
    reply(grant)
    described_class.obtain_oauth_bearer_token(opts)
    route = { client_id: 'console-client', token_uri: described_class::XAI_OAUTH_TOKEN_URI }
    expect(opts).to eq(route.merge(grant_registration: route, scope: described_class::XAI_OAUTH_SCOPE, bearer_token: 'fixture-access', refresh_token: 'fixture-refresh', expires_at: Time.now.to_i + 3600))
    expect(@wire.last[:form]['client_id']).to eq('console-client')
  end

  it 'honors explicit enrollment on a foreground model list, then reuses the cached token' do
    engine[:oauth] = true
    reply(device)
    reply(grant)
    2.times { reply(catalog) }
    2.times { expect(described_class.get_models).to eq(catalog[:data]) }
    expect(@wire.map { |r| r[:path] }).to eq(%w[/oauth2/device/code /oauth2/token /v1/models /v1/models])
    expect(@wire.last(2)).to all(include(auth: 'Bearer fixture-access'))
    expect(engine[:oauth]).to include(enroll: true)
  end

  it 'does not prompt for or use a fallback key after device consent was denied' do
    engine.merge!(key: 'fixture-key', oauth: { enroll: true })
    reply(device)
    reply({ error: 'access_denied' }, status: 400)
    expect { described_class.get_models }.to raise_error(RuntimeError, /denied/)
    expect(@wire.map { |r| r[:path] }).to eq(%w[/oauth2/device/code /oauth2/token])
  end

  it 'rejects malformed OAuth settings before touching the API key or HTTP' do
    engine.merge!(oauth: 'false', key: 'fixture-key')
    expect { described_class.get_models }.to raise_error(ArgumentError, /oauth/i)
    expect { described_class.obtain_oauth_bearer_token }.to raise_error(ArgumentError, /oauth/i)
    expect { described_class.obtain_oauth_bearer_token(['private-fixture']) }.to raise_error(ArgumentError, /oauth/i)
    expect { described_class.obtain_oauth_bearer_token(timeout: 12) }.to raise_error(ArgumentError, /oauth/i)
    expect { described_class.refresh_oauth_bearer_token(refresh_token: 'caller-refresh') }.to raise_error(ArgumentError, /oauth/i)
    expect(@wire).to be_empty
    expect($stdout.string + $stderr.string).to be_empty
  end

  it 'does not substitute grant defaults for a malformed provider mapping' do
    PWN::Config::Env[:ai][:providers][:grok] = false
    expect { described_class.obtain_oauth_bearer_token(timeout: 12) }.to raise_error(ArgumentError, /mapping/)
    expect { described_class.refresh_oauth_bearer_token(refresh_token: 'caller-refresh') }.to raise_error(ArgumentError, /mapping/)
    expect(@wire).to be_empty
    expect($stdout.string + $stderr.string).to be_empty
  end

  it 'refreshes an expiring opaque bearer once and reuses a new grant without an expiry or rotation' do
    engine[:oauth] = { bearer_token: 'fixture-old', expires_at: (Time.now.to_i + 120).to_s, refresh_token: 'fixture-previous' }
    reply(grant.except(:expires_in, :refresh_token))
    2.times { reply(catalog) }
    2.times { expect(described_class.get_models(non_interactive: true)).to eq(catalog[:data]) }
    expect(@wire.map { |r| r[:path] }).to eq(%w[/oauth2/token /v1/models /v1/models])
    expect(@wire.last(2)).to all(include(auth: 'Bearer fixture-access'))
    expect(engine[:oauth]).to include(refresh_token: 'fixture-previous')
    expect(engine[:oauth][:expires_at]).to be_nil
    expect(described_class).to have_received(:persist_oauth_to_vault).once
  end

  it 'trusts a cached opaque bearer before its expiry skew, including one with no expiry metadata' do
    [Time.now.to_i + 121, nil].each do |expiry|
      engine[:oauth] = { bearer_token: 'fixture-cached', expires_at: expiry, refresh_token: 'fixture-previous' }
      reply(catalog)
      expect(described_class.get_models(non_interactive: true)).to eq(catalog[:data])
    end
    expect(@wire).to all(include(auth: 'Bearer fixture-cached', method: 'GET'))
  end

  it 'never lets a later cached or JWT expiry extend an earlier known expiry' do
    now = Time.now.to_i
    [[now - 1, now + 600], [now + 600, now - 1]].each do |cached, exp|
      jwt = "fixture.#{Base64.urlsafe_encode64(JSON.generate(exp: exp), padding: false)}.sig"
      engine.merge!(key: 'fixture-key', oauth: { bearer_token: jwt, expires_at: cached })
      reply(catalog)
      expect(described_class.get_models(non_interactive: true)).to eq(catalog[:data])
    end
    expect(@wire).to all(include(auth: 'Bearer fixture-key', method: 'GET'))
  end

  it 'does not send a cached bearer with a malformed declared expiry' do
    engine[:oauth] = { bearer_token: 'fixture-cached', expires_at: 'later' }
    expect { described_class.get_models(non_interactive: true) }.to raise_error(ArgumentError, /expiry|credentials/i)
    expect(@wire).to be_empty
  end

  it 'keeps enrollment, refresh and model request credentials out of the RestClient log' do
    log = StringIO.new
    allow(RestClient).to receive(:log).and_return(log)
    engine[:oauth] = { enroll: true }
    reply(device)
    reply(grant)
    reply(catalog)
    described_class.get_models
    engine[:oauth][:expires_at] = Time.now.to_i
    reply(grant)
    reply(catalog)
    described_class.get_models
    expect(log.string.empty?).to be(true)
  end

  it 'preserves a configured API key after a failed silent refresh without logging the provider response' do
    engine.merge!(key: 'fixture-key', oauth: { bearer_token: 'fixture-old', expires_at: 1, refresh_token: 'fixture-previous' })
    reply({ error: 'invalid_grant', error_description: 'private-fixture' }, status: 400)
    reply(catalog)
    expect(described_class.get_models(non_interactive: true)).to eq(catalog[:data])
    expect(@wire.map { |r| r[:path] }).to eq(%w[/oauth2/token /v1/models])
    expect(@wire.last[:auth]).to eq('Bearer fixture-key')
    expect($stdout.string + $stderr.string).not_to match(/private-fixture|fixture-(?:key|old|previous)/)
    expect(described_class).not_to have_received(:persist_oauth_to_vault)
  end

  it 'does not expose the contents of unreadable model responses' do
    engine[:key] = 'fixture-key'
    reply('{private-fixture')
    expect { described_class.get_models }.to raise_error(RuntimeError, /model list response/i) { |e| expect(e.full_message).not_to include('private-fixture') }
  end

  it 'rejects malformed configured credentials before they can reach the wire' do
    [{ oauth: { bearer_token: ['private-fixture'] } }, { oauth: { refresh_token: "private-fixture\nsecond" } },
     { key: "private-fixture\r\nsecond" }].each do |config|
      engine.replace(config)
      expect { described_class.get_models(non_interactive: true) }.to raise_error(ArgumentError, /credential/i) { |e| expect(e.full_message).not_to include('private-fixture') }
    end
    expect(@wire).to be_empty
  end
end
