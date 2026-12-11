# frozen_string_literal: true

require 'spec_helper'
require 'tmpdir'
require 'rest-client'

RSpec.shared_context 'OpenAI offline device provider' do
  let(:device) { { device_auth_id: 'fixture-device', user_code: 'fixture-code', interval: 1 } }
  let(:authorized) { { authorization_code: 'fixture-auth-code', code_verifier: 'fixture-verifier' } }
  let(:tokens) { { access_token: 'fixture-access', refresh_token: 'fixture-refresh', expires_in: 3600 } }
  let(:default_registration) do
    { issuer: described_class::OPENAI_OAUTH_ISSUER, token_uri: described_class::OPENAI_OAUTH_TOKEN_URI, client_id: described_class::OPENAI_OAUTH_CLIENT_ID }
  end

  # Only replace the HTTP boundary. A surplus poll must fail rather than hang
  # a test or quietly consume a later exchange as if it were approval.
  def provider_replies(*replies)
    @requests = []
    allow(RestClient::Request).to receive(:execute) do |request|
      @requests << request
      raise IndexError, 'Unexpected OAuth request' if replies.empty?

      reply = replies.shift
      reply = reply.call(request) if reply.respond_to?(:call)
      raise reply if reply.is_a?(Exception)

      body = reply.is_a?(String) ? reply : reply.to_json
      next body if request[:method] == :get

      double(body: body)
    end
  end

  def http_failure(status, body = '')
    RestClient::ExceptionWithResponse.new(double(code: status, body: body.is_a?(String) ? body : body.to_json))
  end

  before do
    @oauth_home = Dir.mktmpdir('pwn-openai-oauth')
    stub_const('PWN::Config::Env', { ai: { providers: { openai: { oauth: {} } } }, driver_opts: { pwn_env_path: File.join(@oauth_home, 'pwn.yaml') } })
    # Even constructing a RestClient request consults the ambient provider.
    allow(Netrc).to receive(:read).and_return(Hash.new { %w[unused-user unused-password] })
    allow($stdin).to receive(:tty?).and_return(true)
    allow($stdout).to receive(:tty?).and_return(true)
    allow(described_class).to receive(:sleep)
    provider_replies(device, authorized, tokens)
  end

  after { FileUtils.remove_entry(@oauth_home) }
end

RSpec.describe PWN::AI::Providers::OpenAI, 'OAuth enrollment persistence' do
  include_context 'OpenAI offline device provider'

  it 'constructs every enrollment and refresh POST without Basic credentials' do
    provider_replies(device, authorized, tokens, tokens)
    oauth = {}
    described_class.obtain_oauth_bearer_token(oauth)
    described_class.refresh_oauth_bearer_token(oauth)

    expect(@requests.map { |options| options[:method] }).to eq(%i[post post post post])
    @requests.each do |options|
      request = RestClient::Request.new(options) # Inspect the effective settings without executing the request.
      expect(request.user).to be_nil
      expect(request.password).to be_nil
    end
  end

  %i[issuer token_uri].each do |field|
    it "rejects an insecure #{field} before requesting even the device code" do
      expect(RestClient::Request).not_to receive(:execute)
      expect { described_class.obtain_oauth_bearer_token(field => 'http://issuer.invalid') }.to raise_error(ArgumentError, /HTTPS/)
    end
  end

  it 'rejects a hostless refresh endpoint before sending the refresh grant' do
    expect(RestClient::Request).not_to receive(:execute)
    expect { described_class.refresh_oauth_bearer_token(token_uri: 'https:/token', refresh_token: 'synthetic') }.to raise_error(ArgumentError, /HTTPS/)
  end

  it 'continues polling on Codex 403 and 404 pending responses before exchanging one complete grant' do
    provider_replies(device, http_failure(403, error: 'authorization_pending'), http_failure(404), authorized, tokens)
    expect(described_class.obtain_oauth_bearer_token({})).to eq('fixture-access')
    paths = ['/api/accounts/deviceauth/usercode', *Array.new(3, '/api/accounts/deviceauth/token'), '/oauth/token']
    expect(@requests.map { |req| URI.parse(req[:url]).path }).to eq(paths)
  end

  [
    ['missing authorization code', { code_verifier: 'fixture-verifier' }],
    ['empty PKCE verifier', { authorization_code: 'fixture-code', code_verifier: ' ' }],
    ['missing both fields', {}],
    ['non-string authorization code', { authorization_code: ['fixture-private'], code_verifier: 'fixture-verifier' }]
  ].each do |label, reply|
    it "stops on a partial poll grant (#{label}) before any exchange" do
      provider_replies(device, reply)
      expect { described_class.obtain_oauth_bearer_token({}) }.to raise_error(RuntimeError, /device.*grant/i)
      expect(@requests.size).to eq(2)
      expect(PWN::Config::Env.dig(:ai, :providers, :openai, :oauth)).to be_empty
    end
  end

  [200, 403, 404].each do |status|
    it "treats an explicit denial as terminal even on HTTP #{status} and never exposes provider details" do
      denied = authorized.merge(error: { code: 'access_denied', message: 'fixture-private' })
      provider_replies(device, status == 200 ? denied : http_failure(status, denied))
      expect { described_class.obtain_oauth_bearer_token({}) }.to raise_error(RuntimeError, /denied/i) { |e| expect(e.full_message).not_to include('fixture-private') }
      expect(@requests.size).to eq(2)
      expect(PWN::Config::Env.dig(:ai, :providers, :openai, :oauth)).to be_empty
    end
  end

  context 'with an enrollment deadline' do
    before do
      @elapsed = 0.0
      allow(Process).to receive(:clock_gettime).and_call_original
      allow(Process).to receive(:clock_gettime).with(Process::CLOCK_MONOTONIC) { @elapsed }
      allow(described_class).to receive(:sleep) { |seconds| @elapsed += seconds }
    end

    it 'does not sleep beyond the remaining budget or poll at expiry, including after 403 pending' do
      provider_replies(device.merge(interval: 2), http_failure(403), authorized, tokens)
      expect { described_class.obtain_oauth_bearer_token(timeout: 3) }.to raise_error(RuntimeError, /timed out/i)
      expect(@elapsed).to be <= 3
      expect(@requests.size).to eq(2)
    end

    it 'honors a shorter provider device-code lifetime than the local timeout' do
      provider_replies(device.merge(interval: 5, expires_in: 2), authorized, tokens)
      expect { described_class.obtain_oauth_bearer_token(timeout: 100) }.to raise_error(RuntimeError, /timed out/i)
      expect(@elapsed).to be <= 2
      expect(@requests.size).to eq(1)
    end

    %i[usercode poll exchange].each_with_index do |phase, index|
      it "rejects a successful #{phase} response arriving at the deadline without storing it" do
        replies = [device, authorized, tokens]
        response = replies.fetch(index)
        replies[index] = lambda do |_req|
          @elapsed = 3.0
          response
        end
        provider_replies(*replies)
        expect { described_class.obtain_oauth_bearer_token(timeout: 3) }.to raise_error(RuntimeError, /timed out/i)
        expect(@requests.size).to eq(index + 1)
        expect(PWN::Config::Env.dig(:ai, :providers, :openai, :oauth)).to be_empty
      end
    end

    it 'bounds every verified HTTPS POST by the remaining time, not a fresh timeout' do
      budgets = []
      allow(Timeout).to receive(:timeout).and_wrap_original do |original, seconds, &block|
        budgets << seconds
        original.call(seconds, &block)
      end
      expect(described_class.obtain_oauth_bearer_token(timeout: 3)).to eq('fixture-access')
      expect(budgets).to eq([3.0, 2.0, 2.0])
      expect(@requests).to all(include(method: :post))
      expect(@requests.map { |req| RestClient::Request.new(req).ssl_opts[:verify_ssl] }).to all(eq(OpenSSL::SSL::VERIFY_PEER))
    end
  end

  it 'bounds a stalled initial provider POST, not just the polling sleeps' do
    completed = false
    provider_replies(lambda { |_req|
      sleep 0.3
      completed = true
      device
    }, authorized, tokens)
    expect { described_class.obtain_oauth_bearer_token(timeout: 0.03) }.to raise_error(RuntimeError, /timed out/i)
    expect(completed).to be(false)
    expect(@requests.size).to eq(1)
  end

  { 'no arguments' => nil, 'a timeout' => { timeout: 10 }, 'an interaction flag' => { non_interactive: false } }.each do |label, overrides|
    it "uses the loaded OAuth client and endpoints on an explicit console call with #{label}" do
      oauth = PWN::Config::Env.dig(:ai, :providers, :openai, :oauth)
      oauth.merge!(client_id: 'fixture-client', issuer: 'https://identity.invalid/tenant/', token_uri: 'https://exchange.invalid/token')
      supplied = overrides&.dup
      result = supplied ? described_class.obtain_oauth_bearer_token(supplied) : described_class.obtain_oauth_bearer_token
      expect(result).to eq('fixture-access')
      expect(@requests.map { |req| req[:url] }).to eq(%w[https://identity.invalid/tenant/api/accounts/deviceauth/usercode https://identity.invalid/tenant/api/accounts/deviceauth/token https://exchange.invalid/token])
      expect(JSON.parse(@requests[0][:payload])).to eq('client_id' => 'fixture-client')
      expect(JSON.parse(@requests[1][:payload])).to eq('device_auth_id' => 'fixture-device', 'user_code' => 'fixture-code')
      expect(URI.decode_www_form(@requests[2][:payload]).to_h).to eq(
        'client_id' => 'fixture-client', 'grant_type' => 'authorization_code', 'code' => 'fixture-auth-code',
        'code_verifier' => 'fixture-verifier', 'redirect_uri' => 'https://identity.invalid/tenant/deviceauth/callback'
      )
      expect(@requests.map { |req| req.dig(:headers, :content_type) }).to eq(%w[application/json application/json application/x-www-form-urlencoded])
      expect(oauth).to include(bearer_token: 'fixture-access')
      expect(supplied).to include(overrides.merge(bearer_token: 'fixture-access', refresh_token: 'fixture-refresh')) if supplied
    end
  end

  it 'honors a configured noninteractive guard even when a console caller supplies options' do
    PWN::Config::Env.dig(:ai, :providers, :openai, :oauth)[:non_interactive] = true
    expect(RestClient::Request).not_to receive(:execute)
    expect { described_class.obtain_oauth_bearer_token(non_interactive: false, timeout: 10) }.to raise_error(RuntimeError, /interactive/i)
  end
end

RSpec.describe PWN::AI::Providers::OpenAI, 'OAuth grant validation and registration' do
  include_context 'OpenAI offline device provider'

  it 'renews the explicitly supplied grant at the configured endpoint with its registered client' do
    endpoint = 'https://login.example.test/tenant/token'
    PWN::Config::Env.dig(:ai, :providers, :openai, :oauth).merge!(client_id: 'fixture-client', token_uri: endpoint, refresh_token: 'other-grant', non_interactive: true)
    supplied = { refresh_token: 'selected-grant', timeout: 10 }
    provider_replies({ access_token: 'fresh-access' })
    expect(described_class.refresh_oauth_bearer_token(supplied)).to eq('fresh-access')
    expect(@requests.map { |request| request[:url] }).to eq([endpoint])
    expect(JSON.parse(@requests.first.fetch(:payload))).to eq('grant_type' => 'refresh_token', 'refresh_token' => 'selected-grant', 'client_id' => 'fixture-client')
    issued_at = default_registration.merge(client_id: 'fixture-client', token_uri: endpoint)
    expect(supplied).to eq(refresh_token: 'selected-grant', timeout: 10, bearer_token: 'fresh-access', grant_registration: issued_at)
  end

  context 'with a registered OAuth client' do
    let(:registration) { { issuer: 'https://identity.example.test/tenant', token_uri: 'https://exchange.example.test/token?tenant=one', client_id: 'registered-client' } }
    let(:live_oauth) { PWN::Config::Env.dig(:ai, :providers, :openai, :oauth) }

    it 'reuses a bound catalog bearer only while its issuing registration matches' do
      PWN::Config::Env[:ai][:providers][:openai][:key] = 'fixture-alternate-key'
      live_oauth.merge!(registration, grant_registration: registration, bearer_token: 'fixture-access')
      provider_replies({ models: [{ slug: 'fixture-model' }] })
      expect(described_class.get_models(non_interactive: true)[:data].first[:id]).to eq('fixture-model')
      expect(@requests.first.dig(:headers, :authorization)).to eq('Bearer fixture-access')

      live_oauth[:client_id] = 'other-client'
      expect(RestClient::Request).not_to receive(:execute)
      expect { described_class.get_models(non_interactive: true) }.to raise_error(ArgumentError, /registration/i)
      expect(live_oauth[:grant_registration]).to eq(registration)
    end

    it 'ignores nil, blank and template registration overrides when renewing' do
      live_oauth.merge!(registration, refresh_token: 'fixture-refresh')
      provider_replies(tokens, tokens, tokens)
      [nil, '  ', 'optional - from configuration'].each do |empty|
        supplied = { refresh_token: 'fixture-refresh', issuer: empty, token_uri: empty, client_id: empty }
        expect(described_class.refresh_oauth_bearer_token(supplied)).to eq(tokens[:access_token])
      end
      expect(@requests.map { |req| req[:url] }).to all(eq(registration[:token_uri]))
      expect(@requests.map { |req| JSON.parse(req[:payload]).fetch('client_id') }).to all(eq(registration[:client_id]))
    end

    it 'keeps the configured issuer for device login and its derived token endpoint' do
      live_oauth.merge!(registration.except(:token_uri))
      described_class.obtain_oauth_bearer_token(issuer: 'required - issuer', token_uri: ' ', client_id: nil)
      issuer = registration.fetch(:issuer)
      expect(@requests.map { |req| req[:url] }).to eq(["#{issuer}/api/accounts/deviceauth/usercode", "#{issuer}/api/accounts/deviceauth/token", "#{issuer}/oauth/token"])
      expect(URI.decode_www_form(@requests.last[:payload]).to_h.fetch('client_id')).to eq(registration[:client_id])
    end

    it 'rejects a different issuer, token path, token query or client before sending a saved refresh grant' do
      previous = registration.merge(refresh_token: 'fixture-refresh', account_id: 'prior-account')
      live_oauth.merge!(previous)
      expect(RestClient::Request).not_to receive(:execute)
      [
        { issuer: 'https://identity.example.test/other' }, { token_uri: 'https://exchange.example.test/other?tenant=one' },
        { token_uri: 'https://exchange.example.test/token?tenant=two' }, { client_id: 'separate-client' }
      ].each do |override|
        supplied = override.merge(refresh_token: 'fixture-refresh')
        expect { described_class.refresh_oauth_bearer_token(supplied) }.to raise_error(ArgumentError, /registration/i)
        expect(supplied).to eq(override.merge(refresh_token: 'fixture-refresh'))
        expect(live_oauth).to eq(previous)
      end
    end

    it 'does not renew a grant known to the console at a conflicting request registration' do
      previous_runtime = Thread.current[:pwn_request_runtime]
      live_oauth.merge!(registration, refresh_token: 'console-grant')
      runtime = instance_double(PWN::AI::Agent::RequestRuntime)
      allow(runtime).to receive(:provider_config).with(:openai).and_return(oauth: registration.merge(client_id: 'request-client'))
      Thread.current[:pwn_request_runtime] = runtime
      expect(RestClient::Request).not_to receive(:execute)
      expect { described_class.refresh_oauth_bearer_token(refresh_token: 'console-grant', client_id: 'request-client') }.to raise_error(ArgumentError, /registration/i)
    ensure
      Thread.current[:pwn_request_runtime] = previous_runtime
    end

    context 'when publishing the issued grant' do
      let(:saved) { {} }

      before do
        @publications = 0
        path = PWN::Config::Env.dig(:driver_opts, :pwn_env_path)
        allow(File).to receive(:exist?).and_call_original
        allow(File).to receive(:exist?).with(path).and_return(true)
        allow(PWN::Vault).to receive(:update) do |_, &update|
          update.call({ ai: { providers: { openai: { oauth: saved } } } })
          @publications += 1 # The real updater publishes only if its block completes.
        end
      end

      it 'keeps the first custom enrollment bound through renewal and a fresh load of the vault row' do
        provider_replies(device, authorized, tokens, { access_token: 'renewed-once', refresh_token: 'rotated' }, { access_token: 'renewed-twice' })
        described_class.obtain_oauth_bearer_token(registration.dup)
        described_class.refresh_oauth_bearer_token(refresh_token: live_oauth.fetch(:refresh_token))
        PWN::Config::Env[:ai][:providers][:openai][:oauth] = saved.dup
        described_class.refresh_oauth_bearer_token(refresh_token: saved.fetch(:refresh_token))
        renewals = @requests.last(2)
        expect(renewals.map { |request| request[:url] }).to eq([registration[:token_uri]] * 2)
        expected = [[registration[:client_id], tokens[:refresh_token]], [registration[:client_id], 'rotated']]
        expect(renewals.map { |request| JSON.parse(request[:payload]).values_at('client_id', 'refresh_token') }).to eq(expected)
        expect(saved).to include(bearer_token: 'renewed-twice', refresh_token: 'rotated')
        expect(@publications).to eq(3)
      end

      it 'refuses renewal when the loaded settings no longer match the issued grant' do
        live_oauth.merge!(registration)
        described_class.obtain_oauth_bearer_token
        changed = saved.merge(registration, token_uri: 'https://exchange.example.test/token?tenant=two')
        PWN::Config::Env[:ai][:providers][:openai][:oauth] = changed.dup
        expect(RestClient::Request).not_to receive(:execute)
        expect { described_class.refresh_oauth_bearer_token(refresh_token: changed[:refresh_token]) }.to raise_error(ArgumentError, /registration/i)
        expect(PWN::Config::Env.dig(:ai, :providers, :openai, :oauth)).to eq(changed)
        expect(@publications).to eq(1)
      end

      it 'does not publish over a separate vault registration, including an existing default-client grant' do
        live_oauth.merge!(registration, refresh_token: 'prior-refresh')
        [registration.merge(issuer: 'https://identity.example.test/other'), registration.merge(token_uri: 'https://exchange.example.test/token?tenant=two'),
         registration.merge(client_id: 'separate-client'), {}].each do |other|
          prior = other.merge(bearer_token: 'vault-access', refresh_token: 'vault-refresh', account_id: 'vault-account')
          saved.replace(prior)
          provider_replies(tokens)
          expect(described_class.refresh_oauth_bearer_token(refresh_token: live_oauth[:refresh_token])).to eq(tokens[:access_token])
          expect(saved).to eq(prior)
          expect(@publications).to eq(0)
        end
      end

      it 'rejects the grant if the caller is itself a live cache reassigned to the default registration' do
        live_oauth.merge!(registration, refresh_token: 'prior-refresh')
        replacement = { refresh_token: 'separate-refresh', account_id: 'separate-account' }
        provider_replies(lambda { |_request|
          live_oauth.replace(replacement)
          tokens
        })
        expect { described_class.refresh_oauth_bearer_token(live_oauth) }.to raise_error(ArgumentError, /registration/i)
        expect(live_oauth).to eq(replacement)
        expect(@publications).to eq(0)
      end

      %i[process request].each do |owner|
        it "keeps a #{owner} registration changed while waiting for the provider untouched" do
          previous_runtime = Thread.current[:pwn_request_runtime]
          destination = registration.merge(refresh_token: 'prior-refresh')
          other = registration.merge(client_id: 'separate-client', refresh_token: 'separate-refresh')
          if owner == :request
            runtime = instance_double(PWN::AI::Agent::RequestRuntime)
            allow(runtime).to receive(:provider_config).with(:openai) { { oauth: destination.dup } }
            expect(runtime).not_to receive(:update_provider_oauth)
            Thread.current[:pwn_request_runtime] = runtime
          else
            PWN::Config::Env[:ai][:providers][:openai][:oauth] = destination
          end
          provider_replies(lambda { |_request|
            destination.replace(other)
            tokens
          })
          expect(described_class.refresh_oauth_bearer_token(refresh_token: 'prior-refresh')).to eq(tokens[:access_token])
          expect(destination).to eq(other)
        ensure
          Thread.current[:pwn_request_runtime] = previous_runtime
        end
      end
    end
  end

  it 'keeps the registered client and prompt restriction across successive request-local renewals' do
    settings = { client_id: 'local-client', token_uri: 'https://login.example.test/local', non_interactive: true }
    stored = settings.merge(refresh_token: 'previous-grant', account_id: 'local-account')
    previous = Thread.current[:pwn_request_runtime]
    runtime = instance_double(PWN::AI::Agent::RequestRuntime)
    allow(runtime).to receive(:provider_config).with(:openai) { { oauth: stored.dup } }
    allow(runtime).to receive(:update_provider_oauth).with(:openai, kind_of(Hash)) { |_engine, oauth| stored = oauth.dup }
    Thread.current[:pwn_request_runtime] = runtime
    provider_replies({ access_token: 'renewed-once', refresh_token: 'rotated-grant' }, { access_token: 'renewed-twice' })
    described_class.refresh_oauth_bearer_token(refresh_token: 'previous-grant', timeout: 5)
    described_class.refresh_oauth_bearer_token(refresh_token: 'rotated-grant')
    expect(@requests.map { |request| request.fetch(:url) }).to eq([settings[:token_uri]] * 2)
    issued_at = default_registration.merge(settings.slice(:client_id, :token_uri))
    expect(stored).to eq(settings.merge(account_id: 'local-account', bearer_token: 'renewed-twice', refresh_token: 'rotated-grant', grant_registration: issued_at))
    expect(PWN::Config::Env.dig(:ai, :providers, :openai, :oauth)).to be_empty
  ensure
    Thread.current[:pwn_request_runtime] = previous
  end

  %i[stdin stdout flag environment].each do |reason|
    it "rejects direct enrollment before HTTP when interaction is disabled by #{reason}" do
      allow($stdin).to receive(:tty?).and_return(false) if reason == :stdin
      allow($stdout).to receive(:tty?).and_return(false) if reason == :stdout
      if reason == :environment
        allow(ENV).to receive(:[]).and_call_original
        allow(ENV).to receive(:[]).with('PWN_NONINTERACTIVE').and_return('1')
      end
      expect(RestClient::Request).not_to receive(:execute)
      expect { described_class.obtain_oauth_bearer_token(non_interactive: reason == :flag) }.to raise_error(RuntimeError, /interactive/i)
    end
  end

  it 'rejects malformed loaded OAuth settings before HTTP on a standalone call' do
    PWN::Config::Env[:ai][:providers][:openai][:oauth] = ['malformed']
    expect(RestClient::Request).not_to receive(:execute)
    expect { described_class.obtain_oauth_bearer_token }.to raise_error(ArgumentError, /oauth/i)
  end

  it 'syncs a standalone enrollment into the live environment and attempts vault persistence' do
    expect(described_class).to receive(:persist_oauth_to_vault).and_call_original
    expect(described_class.obtain_oauth_bearer_token).to eq('fixture-access')
    expect(PWN::Config::Env.dig(:ai, :providers, :openai, :oauth)).to include(bearer_token: 'fixture-access', refresh_token: 'fixture-refresh')
  end

  it 'does not print bearer or refresh tokens when enrollment succeeds without a vault' do
    output = StringIO.new
    original = $stdout
    $stdout = output
    allow(output).to receive(:tty?).and_return(true)
    described_class.obtain_oauth_bearer_token
    expect(output.string).not_to include('fixture-access', 'fixture-refresh')
    expect(output.string).to include('session only')
  ensure
    $stdout = original
  end

  it 'stops before displaying or polling an errored or malformed user-code response' do
    [device.merge(error: 'fixture-private'), device.merge(user_code: ['fixture-private'])].each do |reply|
      provider_replies(reply)
      expect(described_class).not_to receive(:puts)
      expect { described_class.obtain_oauth_bearer_token({}) }.to raise_error(RuntimeError, /device/i) { |e| expect(e.full_message).not_to include('fixture-private') }
      expect(@requests.size).to eq(1)
    end
  end

  context 'when replacing a previous grant' do
    let(:previous) { { bearer_token: 'prior-access', refresh_token: 'prior-refresh', id_token: 'prior-id', account_id: 'prior-account', expires_at: 1 } }
    let(:supplied) { previous.dup }
    let(:live) { PWN::Config::Env.dig(:ai, :providers, :openai, :oauth) }
    let(:now) { Time.utc(2030, 1, 1) }

    before do
      live.merge!(previous)
      allow(Time).to receive(:now).and_return(now)
    end

    def jwt_expiring_at(expiry)
      "fixture.#{Base64.urlsafe_encode64({ exp: expiry }.to_json, padding: false)}.signature"
    end

    def request_grant(flow, reply)
      if flow == :device
        provider_replies(device, authorized, reply)
        described_class.obtain_oauth_bearer_token(supplied)
      else
        provider_replies(reply)
        described_class.refresh_oauth_bearer_token(supplied)
      end
    end

    def expect_unpublished(flow, reply, reason)
      expect(described_class).not_to receive(:persist_oauth_to_vault)
      expect { request_grant(flow, reply) }.to raise_error(RuntimeError, reason)
      expect([supplied, live]).to all(eq(previous))
    end

    %i[device refresh].each do |flow|
      it "rejects an explicit non-Bearer or null token type on #{flow} without replacing the grant" do
        ['MAC', nil].each { |type| expect_unpublished(flow, tokens.merge(token_type: type), /grant.*Bearer/i) }
      end

      it "rejects an expired access JWT on #{flow} even with a future ID token and positive lifetime" do
        [now.to_i - 1, now.to_i].each do |expiry|
          reply = tokens.merge(access_token: jwt_expiring_at(expiry), id_token: jwt_expiring_at(now.to_i + 3600))
          expect_unpublished(flow, reply, /grant.*access_token/i)
        end
      end
    end

    it 'accepts a still-valid device grant inside the early-refresh window and clears the old identity' do
      access = jwt_expiring_at(now.to_i + 1)
      expect(request_grant(:device, tokens.merge(access_token: access, token_type: 'Bearer'))).to eq(access)
      expect([supplied, live].map { |grant| grant.except(:expires_at) }).to all(eq(bearer_token: access, refresh_token: tokens[:refresh_token], grant_registration: default_registration))
    end

    it 'accepts a future fractional JWT expiry without rounding it down' do
      access = jwt_expiring_at(now.to_f + 0.5)
      expect(request_grant(:refresh, tokens.merge(access_token: access))).to eq(access)
    end

    it 'does not interpret fields in a two-part opaque access token as JWT claims' do
      metadata = Base64.urlsafe_encode64({ exp: 1 }.to_json, padding: false)
      access = "opaque.#{metadata}"
      expect(request_grant(:refresh, tokens.merge(access_token: access))).to eq(access)
    end

    [{}, { token_type: 'bEaReR' }].each do |type|
      it "accepts opaque access on refresh with #{type.empty? ? 'an omitted' : 'a case-insensitive Bearer'} token type" do
        access = 'fixture.opaque.access'
        expect(request_grant(:refresh, type.merge(access_token: access))).to eq(access)
        expect([supplied, live]).to all(eq(previous.except(:expires_at).merge(bearer_token: access, grant_registration: default_registration)))
      end
    end
  end

  it 'never publishes incomplete or errored first grants, even when replacing existing credentials' do
    old = { bearer_token: 'previous-access', refresh_token: 'previous-refresh' }
    oauth = old.dup
    expect(described_class).not_to receive(:persist_oauth_to_vault)
    [tokens.except(:refresh_token), tokens.merge(access_token: ' '), tokens.merge(error: 'fixture-private'), tokens.merge(expires_in: ['fixture-private'])].each do |reply|
      provider_replies(device, authorized, reply)
      expect { described_class.obtain_oauth_bearer_token(oauth) }.to raise_error(RuntimeError, /grant/i) { |e| expect(e.full_message).not_to include('fixture-private') }
      expect(oauth).to eq(old)
      expect(PWN::Config::Env.dig(:ai, :providers, :openai, :oauth)).to be_empty
    end
  end

  it 'never includes raw error bodies, transport messages or JSON parser excerpts in enrollment errors' do
    [http_failure(400, 'fixture-private'), IOError.new('fixture-private'), 'fixture-private is not JSON', ['fixture-private']].each do |reply|
      provider_replies(device, reply)
      expect { described_class.obtain_oauth_bearer_token({}) }.to raise_error(RuntimeError, /OpenAI OAuth/) { |e| expect(e.full_message).not_to include('fixture-private') }
      expect(@requests.size).to eq(2)
    end
  end

  it 'redacts refresh failures and never replaces the previous credentials with invalid values' do
    old = { refresh_token: 'previous-refresh', bearer_token: 'previous-access' }
    expect(described_class).not_to receive(:persist_oauth_to_vault)
    [http_failure(401, 'fixture-private'), 'fixture-private is not JSON', tokens.merge(access_token: []), tokens.merge(refresh_token: ' '), tokens.merge(error: 'fixture-private')].each do |reply|
      oauth = old.dup
      provider_replies(reply)
      expect { described_class.refresh_oauth_bearer_token(oauth) }.to raise_error(RuntimeError, /OpenAI OAuth/) { |e| expect(e.full_message).not_to include('fixture-private') }
      expect(oauth).to eq(old)
      expect(PWN::Config::Env.dig(:ai, :providers, :openai, :oauth)).to be_empty
    end
  end
end

RSpec.describe PWN::AI::Providers::OpenAI, 'OAuth enrollment persistence on disk' do
  include_context 'OpenAI offline device provider'

  context 'with an existing encrypted vault' do
    let(:vault_registration) { {} }

    before do
      @vault_path = PWN::Config::Env.dig(:driver_opts, :pwn_env_path)
      @decryptor_path = File.join(@oauth_home, 'custom.decryptor')
      PWN::Config::Env[:driver_opts][:pwn_dec_path] = @decryptor_path
      cipher = OpenSSL::Cipher.new('aes-256-cbc')
      @vault_key = Base64.strict_encode64(cipher.random_key)
      @vault_iv = Base64.strict_encode64(cipher.random_iv)
      File.write(@decryptor_path, YAML.dump({ key: @vault_key, iv: @vault_iv }))
      File.write(@vault_path, YAML.dump({ unrelated: 'preserved', ai: { providers: { openai: { model: 'test-model', oauth: vault_registration.merge(refresh_token: 'previous-refresh') } } } }))
      PWN::Vault.encrypt(file: @vault_path, key: @vault_key, iv: @vault_iv)
      @original_ciphertext = File.binread(@vault_path)
    end

    it 'leaves the original vault encrypted and unchanged if re-encryption fails' do
      allow(PWN::Vault).to receive(:encrypt_data).and_raise(IOError, 'fixture write failure')
      expect(described_class.send(:persist_oauth_to_vault, oauth: { bearer_token: 'fixture-access' }, registration: default_registration)).to be(false)
      expect(File.binread(@vault_path)).to eq(@original_ciphertext)
      expect(Dir.children(@oauth_home)).to match_array(%w[pwn.yaml custom.decryptor])
    end

    it 'does not expose vault contents through persistence exception messages' do
      allow(PWN::Vault).to receive(:encrypt_data).and_raise(IOError, 'fixture-access in parser context')
      expect do
        described_class.send(:persist_oauth_to_vault, oauth: { bearer_token: 'fixture-access' }, registration: default_registration)
      end.to output(/vault persistence failed.*IOError/).to_stderr
      expect do
        described_class.send(:persist_oauth_to_vault, oauth: { bearer_token: 'fixture-access' }, registration: default_registration)
      end.not_to output(/fixture-access/).to_stderr
    end

    it 'persists enrollment with the same decryptor, restrictive permissions and unrelated settings intact' do
      decryptor_before = File.binread(@decryptor_path)
      oauth = { account_id: 'fixture-account' }
      described_class.obtain_oauth_bearer_token(oauth)
      expect(PWN::Vault.file_encrypted?(file: @vault_path)).to be(true)
      expect(File.stat(@vault_path).mode & 0o777).to eq(0o600)
      expect(File.binread(@decryptor_path)).to eq(decryptor_before)
      persisted = PWN::Vault.dump(file: @vault_path, key: @vault_key, iv: @vault_iv)
      expect(persisted[:unrelated]).to eq('preserved')
      expect(persisted.dig(:ai, :providers, :openai, :model)).to eq('test-model')
      expect(persisted.dig(:ai, :providers, :openai, :oauth)).to include(oauth)
      expect(persisted.dig(:ai, :providers, :openai, :oauth, :expires_at)).to be > Time.now.to_i
      expect(Dir.children(@oauth_home)).to match_array(%w[pwn.yaml custom.decryptor])
    end

    it 'persists rotated refresh credentials as well as first enrollment' do
      allow(RestClient::Request).to receive(:execute).and_return(double(body: { access_token: 'rotated-access', refresh_token: 'rotated-refresh', expires_in: 3600 }.to_json))
      expect(described_class.refresh_oauth_bearer_token(refresh_token: 'previous-refresh')).to eq('rotated-access')
      persisted = PWN::Vault.dump(file: @vault_path, key: @vault_key, iv: @vault_iv)
      expect(persisted.dig(:ai, :providers, :openai, :oauth)).to include(bearer_token: 'rotated-access', refresh_token: 'rotated-refresh')
      expect(PWN::Config::Env.dig(:ai, :providers, :openai, :oauth)).to include(bearer_token: 'rotated-access', refresh_token: 'rotated-refresh')
    end

    it 'does not reapply an old expiry to a fresh grant without expires_in, in memory or in the vault' do
      old = { refresh_token: 'previous-refresh', bearer_token: 'old-access', expires_at: 1 }
      oauth = PWN::Config::Env.dig(:ai, :providers, :openai, :oauth).merge!(old)
      PWN::Vault.update(file: @vault_path, decryptor_file: @decryptor_path) { |cfg| cfg.dig(:ai, :providers, :openai, :oauth).merge!(old) }
      provider_replies({ access_token: 'new-access' }, { models: [] }, { models: [] })
      allow(PWN::HTTP::TransparentBrowser).to receive(:open).with(browser_type: :rest).and_return(browser: RestClient)
      2.times { expect(described_class.get_models(non_interactive: true)[:data]).to be_empty }
      expect(@requests.map { |req| req[:method] }).to eq(%i[post get get])
      expect(oauth[:expires_at]).to be_nil
      saved = PWN::Vault.dump(file: @vault_path, key: @vault_key, iv: @vault_iv).dig(:ai, :providers, :openai, :oauth)
      expect(saved).to include(bearer_token: 'new-access', refresh_token: 'previous-refresh')
      expect(saved[:expires_at]).to be_nil
    end

    context 'with a previous account identity' do
      def identity_token(subject, account = nil)
        claims = { sub: subject }
        claims['https://api.openai.com/auth'] = { chatgpt_account_id: account } if account
        "header.#{Base64.urlsafe_encode64(claims.to_json, padding: false)}.signature"
      end

      let(:live) { PWN::Config::Env.dig(:ai, :providers, :openai, :oauth) }
      let(:previous) { { bearer_token: 'old-access', refresh_token: 'previous-refresh', id_token: identity_token('old-user', 'old-account'), account_id: 'old-account' } }
      let(:supplied) { previous.dup }
      let(:saved) { PWN::Vault.dump(file: @vault_path, key: @vault_key, iv: @vault_iv).dig(:ai, :providers, :openai, :oauth) }

      before do
        live.merge!(previous)
        PWN::Vault.update(file: @vault_path, decryptor_file: @decryptor_path) { |cfg| cfg.dig(:ai, :providers, :openai, :oauth).merge!(previous) }
        allow(PWN::HTTP::TransparentBrowser).to receive(:open).with(browser_type: :rest).and_return(browser: RestClient)
      end

      [
        ['no ID token', nil, nil],
        ['a new subject but no account claim', 'new-user', nil],
        ['a different account', 'new-user', 'new-account']
      ].each do |label, subject, account|
        it "replaces the device grant identity in the caller, session, vault and catalog request for #{label}" do
          new_id = identity_token(subject, account) if subject
          identity = { id_token: new_id, account_id: account }.compact
          provider_replies(device, authorized, tokens.merge(identity.slice(:id_token)), { models: [] })
          expect(described_class.obtain_oauth_bearer_token(supplied)).to eq('fixture-access')
          expect(described_class.get_models(non_interactive: true)[:data]).to be_empty
          expect([supplied, live, saved].map { |cfg| cfg.slice(:id_token, :account_id) }).to all(eq(identity))
          expect([supplied, live, saved]).to all(include(bearer_token: 'fixture-access', refresh_token: 'fixture-refresh'))
          expect(@requests.last[:headers].slice(:authorization, 'ChatGPT-Account-Id')).to eq({ authorization: 'Bearer fixture-access', 'ChatGPT-Account-Id' => account }.compact)
        end
      end

      it 'retains same-account metadata when a refresh omits identity, even with refresh-token rotation' do
        provider_replies({ access_token: 'renewed-access', refresh_token: 'rotated-refresh' })
        expect(described_class.refresh_oauth_bearer_token(supplied)).to eq('renewed-access')
        expect([supplied, live, saved]).to all(include(previous.slice(:id_token, :account_id).merge(bearer_token: 'renewed-access', refresh_token: 'rotated-refresh')))
      end

      it 'drops the superseded account claim when a refresh identifies a different subject without an account' do
        new_id = identity_token('new-user')
        provider_replies({ access_token: 'renewed-access', id_token: new_id })
        expect(described_class.refresh_oauth_bearer_token(supplied)).to eq('renewed-access')
        expect([supplied, live, saved].map { |cfg| cfg.slice(:id_token, :account_id) }).to all(eq(id_token: new_id))
      end

      it 'retains the account claim when a replacement ID token identifies the same subject' do
        new_id = identity_token('old-user')
        provider_replies({ access_token: 'renewed-access', id_token: new_id })
        expect(described_class.refresh_oauth_bearer_token(supplied)).to eq('renewed-access')
        expect([supplied, live, saved]).to all(include(id_token: new_id, account_id: 'old-account'))
      end

      it 'does not inherit an unrelated stored identity when refreshing a separately supplied grant' do
        other = { refresh_token: 'other-refresh' }
        provider_replies({ access_token: 'other-access' })
        expect(described_class.refresh_oauth_bearer_token(other)).to eq('other-access')
        expect([other, live, saved].map { |cfg| cfg.slice(:id_token, :account_id) }).to all(be_empty)
      end
    end

    context 'with a matching custom registration in the vault' do
      let(:vault_registration) { { issuer: 'https://id.invalid/test', client_id: 'custom-client' } }

      it 'lists Codex models after a silent refresh without rotation and persists the original refresh token' do
        engine = PWN::Config::Env.dig(:ai, :providers, :openai)
        engine[:key] = 'platform-fixture'
        oauth = engine[:oauth]
        oauth.merge!(vault_registration, bearer_token: 'expired-access', expires_at: 1, refresh_token: 'previous-refresh')
        claims = { 'https://api.openai.com/auth' => { chatgpt_account_id: 'fixture-account' } }
        id_token = "header.#{Base64.urlsafe_encode64(claims.to_json, padding: false)}.signature"
        provider_replies({ access_token: 'new-access', expires_in: 900, id_token: id_token }, { models: [{ slug: 'catalog-model' }] })
        allow(PWN::HTTP::TransparentBrowser).to receive(:open).with(browser_type: :rest).and_return(browser: RestClient)

        expect(described_class.get_models(non_interactive: true)[:data].first[:id]).to eq('catalog-model')
        expect(@requests.size).to eq(2)
        refresh, list = @requests
        expect(refresh).to include(method: :post, url: 'https://id.invalid/test/oauth/token')
        expect(RestClient::Request.new(refresh).ssl_opts[:verify_ssl]).to eq(OpenSSL::SSL::VERIFY_PEER)
        expect(JSON.parse(refresh[:payload])).to eq('client_id' => 'custom-client', 'grant_type' => 'refresh_token', 'refresh_token' => 'previous-refresh')
        expect(list).to include(method: :get, url: 'https://chatgpt.com/backend-api/codex/models')
        expect(list[:headers]).to include(authorization: 'Bearer new-access', 'ChatGPT-Account-Id' => 'fixture-account', params: { client_version: '1.0.0' })
        expect(oauth).to include(bearer_token: 'new-access', refresh_token: 'previous-refresh', id_token: id_token, account_id: 'fixture-account')
        expect(oauth[:expires_at]).to be > Time.now.to_i
        persisted = PWN::Vault.dump(file: @vault_path, key: @vault_key, iv: @vault_iv)
        expect(persisted.dig(:ai, :providers, :openai, :oauth)).to include(oauth.slice(:bearer_token, :refresh_token, :id_token, :account_id, :expires_at, :grant_registration))
      end
    end
  end
end

describe PWN::AI::Providers::OpenAI do
  it 'preserves explicit and configured zero temperature on the actual nonreasoning wire' do
    stub_const('PWN::Config::Env', { ai: { providers: { openai: { model: 'gpt-4o', temp: 0, key: 'fixture' } } } })
    payloads = []
    allow(RestClient::Request).to receive(:execute) do |args|
      payloads << JSON.parse(args[:payload], symbolize_names: true)
      { choices: [{ message: { role: 'assistant', content: 'ok' }, finish_reason: 'stop' }] }.to_json
    end
    described_class.chat_with_tools(messages: [{ role: 'user', content: 'fixture' }], tools: [], temp: 0)
    described_class.chat_with_tools(messages: [{ role: 'user', content: 'fixture' }], tools: [])
    expect(payloads.size).to eq(2)
    expect(payloads.map { |row| row[:temperature] }).to eq([0.0, 0.0])
  end

  it 'should display information for authors' do
    authors_response = PWN::AI::Providers::OpenAI
    expect(authors_response).to respond_to :authors
  end

  it 'should display information for existing help method' do
    help_response = PWN::AI::Providers::OpenAI
    expect(help_response).to respond_to :help
  end

  it 'chat_with_tools sanitizes messages via Loop.openai_wire_messages' do
    src = File.read(described_class.method(:chat_with_tools).source_location.first)
    expect(src).to match(/openai_wire_messages/)
  end

  it 'does not expose get_plan_usage' do
    expect(described_class).not_to respond_to(:get_plan_usage)
  end

  it 'open_ai_rest_call swallows ReadTimeout quietly without ERROR: print' do
    src = File.read(described_class.method(:chat).source_location.first)
    expect(src).to match(/RestClient::Exceptions::Timeout/)
    expect(src).to match(/quiet: opts\[:quiet\]/)
    timeout_rescue = src[/rescue RestClient::Exceptions::Timeout.*?rescue RestClient::ExceptionWithResponse/m]
    expect(timeout_rescue).not_to match(/puts "ERROR:/)
  end

  it 'chat_with_tools honors PromptCache when prompt_cache is on' do
    src = File.read(described_class.method(:chat_with_tools).source_location.first)
    expect(src).to include('PromptCache.openai_messages')
    expect(src).to include('prompt_cache_key')
    expect(src).to include('enabled?(engine: :openai)')
  end

  it 'forwards an explicit none effort on Responses models that support it' do
    body = described_class.send(:responses_http_body, model: 'gpt-5.5', messages: [], reasoning_effort: 'none')
    expect(body[:reasoning]).to include(effort: 'none')
  end

  # The Codex catalog advertised "ultra" (maximum reasoning plus the Codex
  # client's own task delegation) for a model; the API refused it on every
  # hop with 400 invalid_value and the mission ended before its first tool.
  it 'sends the API level for a catalog-only reasoning effort' do
    body = described_class.send(:responses_http_body, model: 'gpt-6.2-astra', messages: [], reasoning_effort: 'ultra')
    expect(body[:reasoning]).to include(effort: 'max')
    expect(described_class.send(:api_reasoning_efforts, efforts: %w[ultra max xhigh low bogus])).to eq(%w[low xhigh max])
  end

  # The session-title path asks for the cheapest effort; the chat path maps
  # none to minimal and this model answers 400 unsupported_value (not
  # invalid_value) naming low..max. The same correction applies: nearest
  # accepted level at or below the request, here the lowest offered.
  it 'corrects an unsupported_value refusal of reasoning.effort to the lowest level the model names' do
    refusal = { error: { message: "Unsupported value: 'minimal' is not supported with the 'gpt-6.2-astra' model. Supported values are: 'low', 'medium', 'high', 'xhigh', and 'max'.",
                         type: 'invalid_request_error', param: 'reasoning.effort', code: 'unsupported_value' } }
    error = RestClient::BadRequest.new(double(code: 400, body: refusal.to_json), 400)
    expect(described_class.send(:reasoning_effort_correction, error: error, effort: 'minimal')).to eq(from: 'minimal', to: 'low')
    other = { error: { message: 'Unsupported parameter', type: 'invalid_request_error', param: 'temperature', code: 'unsupported_value' } }
    expect(described_class.send(:reasoning_effort_correction, error: RestClient::BadRequest.new(double(code: 400, body: other.to_json), 400), effort: 'minimal')).to be_nil
  end

  it 'retries once with the level the API names after a 400 invalid_value on reasoning.effort, then remembers and persists it' do
    oauth_home = Dir.mktmpdir('pwn-openai-effort')
    vault = File.join(oauth_home, 'pwn.yaml')
    key = Base64.strict_encode64('k' * 32)
    iv = Base64.strict_encode64('i' * 16)
    File.write("#{vault}.decryptor", YAML.dump(key: key, iv: iv))
    File.write(vault, YAML.dump(ai: { providers: { openai: { model: 'gpt-5.5', reasoning_effort: 'xhigh' } } }))
    PWN::Vault.encrypt(file: vault, key: key, iv: iv)
    stub_const('PWN::Config::Env', { ai: { providers: { openai: { key: 'fixture-key', model: 'gpt-5.5', reasoning_effort: 'xhigh' } } },
                                     driver_opts: { pwn_env_path: vault, pwn_dec_path: "#{vault}.decryptor" } })
    allow(Netrc).to receive(:read).and_return(Hash.new { %w[unused-user unused-password] })
    allow(PWN::HTTP::TransparentBrowser).to receive(:open).with(browser_type: :rest).and_return(browser: RestClient)
    requests = []
    refusal = { error: { message: "Invalid value: 'xhigh'. Supported values are: 'low', 'medium', and 'high'.", type: 'invalid_request_error', param: 'reasoning.effort', code: 'invalid_value' } }
    allow(RestClient::Request).to receive(:execute) do |request|
      requests << JSON.parse(request[:payload], symbolize_names: true)
      raise RestClient::BadRequest.new(double(code: 400, body: refusal.to_json), 400) if requests.length == 1

      double(body: { id: 'fixture' }.to_json)
    end

    response = described_class.send(:open_ai_rest_call, http_method: :post, rest_call: 'chat/completions', quiet: true, http_body: { model: 'gpt-5.5', messages: [], reasoning_effort: 'xhigh' })
    expect(JSON.parse(response.body)).to eq('id' => 'fixture')
    expect(requests.map { |body| body[:reasoning_effort] }).to eq(%w[xhigh high])
    expect(PWN::Config::Env.dig(:ai, :providers, :openai, :reasoning_effort)).to eq('high')
    saved = PWN::Vault.dump(file: vault, key: key, iv: iv)
    expect(saved.dig(:ai, :providers, :openai, :reasoning_effort)).to eq('high')
    expect(described_class.send(:wire_reasoning_effort, effort: 'xhigh', model: 'gpt-5.5')).to eq('high'), 'the process remembers the accepted level'
    expect(described_class.send(:wire_reasoning_effort, effort: 'xhigh', model: 'gpt-6-astra')).to eq('xhigh'), 'other models keep their own vocabulary'

    # A second refusal for another reason is not retried as an effort problem.
    other = { error: { message: 'Unsupported parameter', type: 'invalid_request_error', param: 'temperature', code: 'unsupported_parameter' } }
    allow(RestClient::Request).to receive(:execute).and_raise(RestClient::BadRequest.new(double(code: 400, body: other.to_json), 400))
    expect { described_class.send(:open_ai_rest_call, http_method: :post, rest_call: 'chat/completions', quiet: true, http_body: { model: 'gpt-5.5', messages: [] }) }.to raise_error(RestClient::BadRequest)
  ensure
    described_class.send(:reasoning_effort_overrides).clear
    FileUtils.remove_entry(oauth_home) if oauth_home && File.directory?(oauth_home)
  end

  it 'treats gpt-5 family as reasoning models' do
    expect(described_class.send(:reasoning_model?, model: 'gpt-5.5')).to eq(true)
    expect(described_class.send(:reasoning_model?, model: 'gpt-5-mini')).to eq(true)
    expect(described_class.send(:reasoning_model?, model: 'gpt-6-astra')).to eq(true)
    expect(described_class.send(:reasoning_model?, model: 'gpt-4o')).to eq(false)
  end

  it 'routes gpt-6-astra and gpt-5.4+ tool calls to responses, gpt-4o to chat/completions' do
    tools = [{ type: 'function', function: { name: 'shell' } }]
    expect(described_class.api_endpoint(model: 'gpt-6-astra', tools: tools)).to eq('responses')
    expect(described_class.api_endpoint(model: 'gpt-5.5', tools: tools)).to eq('responses')
    expect(described_class.api_endpoint(model: 'gpt-5.6-terra', tools: tools)).to eq('responses')
    expect(described_class.api_endpoint(model: 'gpt-4o', tools: tools)).to eq('chat/completions')
    expect(described_class.api_endpoint(model: 'gpt-5-mini', tools: tools)).to eq('chat/completions')
  end

  it 'converts chat tools and messages into Responses function items' do
    tools = [{
      type: 'function',
      function: { name: 'shell', description: 'run', parameters: { type: 'object', properties: {} } }
    }]
    msgs = [
      { role: 'system', content: 'sys' },
      { role: 'user', content: 'hi' },
      { role: 'assistant', tool_calls: [{ id: 'c1', type: 'function', function: { name: 'shell', arguments: '{}' } }] },
      { role: 'tool', tool_call_id: 'c1', content: 'ok' }
    ]
    body = described_class.send(:responses_http_body, model: 'gpt-6-astra', messages: msgs, tools: tools, max_tokens: 128)
    expect(body[:model]).to eq('gpt-6-astra')
    expect(body[:instructions]).to include('sys')
    expect(body[:tools].first[:name]).to eq('shell')
    expect(body[:tools].first).not_to have_key(:function)
    expect(body[:input]).to include(hash_including(type: 'function_call_output', call_id: 'c1'))
    expect(body).not_to have_key(:messages)
    expect(body).not_to have_key(:reasoning_effort)
    expect(body[:max_output_tokens]).to eq(128)
  end

  it 'parses Responses function_call output into Loop assistant_message tool_calls' do
    raw = {
      output_text: '',
      output: [
        { type: 'function_call', call_id: 'c1', name: 'shell', arguments: '{"cmd":"id"}' },
        { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: '' }] }
      ]
    }
    out = described_class.send(:parse_responses, raw: raw)
    msg = out[:assistant_message]
    expect(msg[:tool_calls].first[:id]).to eq('c1')
    expect(msg[:tool_calls].first[:function][:name]).to eq('shell')
    expect(msg[:_native_content]).to eq(raw[:output])
  end

  it 'attaches Responses reasoning summaries as thinking for the task TUI' do
    raw = {
      output_text: 'done',
      output: [
        { type: 'reasoning', summary: [{ type: 'summary_text', text: 'Check the service banner first.' }] },
        { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'done' }] }
      ]
    }
    out = described_class.send(:parse_responses, raw: raw)
    expect(out[:assistant_message][:thinking]).to include('Check the service banner first.')
  end

  describe 'completed OAuth response normalization' do
    def response_event(type, fields = {})
      "data: #{fields.merge(type: type).to_json}\n\n"
    end

    before do
      stub_const('PWN::Config::Env', { ai: { providers: { openai: { model: 'gpt-6-astra', oauth: { bearer_token: 'fixture-token' } } } } })
      allow(PWN::HTTP::TransparentBrowser).to receive(:open).and_return(browser: RestClient)
      allow(PWN::Log::TTYSpinner).to receive(:stop)
      allow(described_class).to receive(:obtain_oauth_bearer_token).and_raise('Unexpected enrollment')
      allow(described_class).to receive(:refresh_oauth_bearer_token).and_raise('Unexpected refresh')
      allow(RestClient::Request).to receive(:execute).and_raise('Unexpected HTTP request')
    end

    [
      [],
      [{ type: 'reasoning', encrypted_content: 'fixture-secret' }],
      [{ type: 'message', content: [{ type: 'output_text', text: " \n " }] }],
      [{ type: 'fixture-secret', content: 'fixture-secret' }]
    ].each_with_index do |native, index|
      it "rejects unusable completed output shape #{index} with sanitized structural diagnostics" do
        expect(RestClient::Request).to receive(:execute).once.and_return(
          response_event('response.completed', response: { status: 'completed', id: 'fixture-secret', output: native })
        )
        expect do
          described_class.chat_with_tools(messages: [{ role: 'user', content: 'Check' }], quiet: true)
        end.to raise_error(RuntimeError) { |error|
          expect(error.message).to include('OpenAI Responses protocol error', 'no usable assistant text or function calls', "output_items=#{native.length}", 'Check provider response compatibility')
          expect(error.message).not_to include('fixture-secret')
          expect(PWN::AI::Agent::ProviderHop.transient?(error: error)).to be(false)
        }
      end
    end

    it 'uses message text when the top-level text convenience field is whitespace' do
      raw = { status: 'completed', output_text: " \n", output: [{ type: 'message', content: [{ type: 'output_text', text: 'Actual answer' }] }] }
      expect(described_class.send(:parse_responses, raw: raw).dig(:assistant_message, :content)).to eq('Actual answer')
    end

    it 'keeps authoritative terminal output instead of duplicating buffered done items' do
      item = { type: 'message', content: [{ type: 'output_text', text: 'Answer' }] }
      stream = response_event('response.output_item.done', output_index: 0, item: item)
      stream << response_event('response.completed', response: { status: 'completed', output: [item] })
      raw = described_class.send(:decode_responses_stream, response: stream)
      expect(described_class.send(:parse_responses, raw: raw)[:assistant_message]).to include(content: 'Answer', _native_content: [item])
    end

    it 'does not invent output from deltas when a completed response contains no done items' do
      stream = response_event('response.output_text.delta', delta: 'Partial private text')
      stream << response_event('response.completed', response: { status: 'completed', output: [] })
      expect(RestClient::Request).to receive(:execute).once.and_return(stream)
      expect do
        described_class.chat_with_tools(messages: [{ role: 'user', content: 'Check' }], quiet: true)
      end.to raise_error(RuntimeError, /protocol error.*output_items=0/)
    end

    it 'surfaces refusal content instead of normalizing it to a blank assistant' do
      native = [{ type: 'message', role: 'assistant', content: [{ type: 'refusal', refusal: 'Cannot fulfill this request.' }] }]
      expect(RestClient::Request).to receive(:execute).once.and_return(
        response_event('response.completed', response: { status: 'completed', output: native })
      )
      result = described_class.chat_with_tools(messages: [{ role: 'user', content: 'Check' }], quiet: true)
      expect(result[:assistant_message]).to include(content: 'Cannot fulfill this request.', _native_content: native, tool_calls: [])
    end

    it 'recovers ordered native calls and text when terminal output is an empty array' do
      native = [
        { type: 'reasoning', encrypted_content: 'fixture-encrypted' },
        { type: 'function_call', call_id: 'call_1', name: 'shell', arguments: '{"cmd":"pwd"}' },
        { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'Checking.' }] }
      ]
      stream = [2, 0, 1].map { |index| response_event('response.output_item.done', output_index: index, item: native[index]) }.join
      stream << response_event('response.completed', response: { status: 'completed', output: [], usage: { output_tokens: 9 } })
      expect(RestClient::Request).to receive(:execute).once.and_return(stream)

      result = described_class.chat_with_tools(messages: [{ role: 'user', content: 'Check' }], quiet: true)
      expect(result[:assistant_message]).to include(
        content: 'Checking.', _native_content: native,
        tool_calls: [{ id: 'call_1', type: 'function', function: { name: 'shell', arguments: '{"cmd":"pwd"}' } }]
      )
      expect(result.dig(:choices, 0, :message)).to eq(result[:assistant_message])
      expect(result[:usage]).to eq(output_tokens: 9)
    end
  end

  it 'caps chat_with_tools completion tokens and does not retry quota 429s' do
    src = File.read(described_class.method(:chat_with_tools).source_location.first)
    expect(src).to include('max_completion_tokens')
    rest = File.read(described_class.method(:chat).source_location.first)
    expect(rest).to include('quota_exhausted?')
  end
end

# A Codex refresh token is single-use. The grant a hop renews must be the
# grant the next hop reads — in the request runtime, in the live
# configuration other threads and the next request snapshot — and a copy
# another holder renewed is adopted instead of refreshing with a consumed
# token.
RSpec.describe PWN::AI::Providers::OpenAI, 'OAuth renewal across copies of one grant' do
  include_context 'OpenAI offline device provider'

  let(:expired) { default_registration.merge(grant_registration: default_registration, bearer_token: 'stale-bearer', refresh_token: 'stale-refresh', expires_at: 1_700_000_000 - 10) }
  let(:catalog) { { object: 'list', data: [{ id: 'fixture-model' }] } }

  def runtime_with(oauth)
    runtime = PWN::AI::Agent::RequestRuntime.new(
      request: 'fixture', session_id: 'openai-renewal', artifact_root: @oauth_home, trace: false,
      provider_config: { active: :openai, providers: { openai: { model: 'fixture', oauth: Marshal.load(Marshal.dump(oauth)) } } }
    )
    Thread.current[:pwn_request_runtime] = runtime
    runtime
  end

  before do
    @now = 1_700_000_000
    allow(Time).to receive(:now) { Time.at(@now) }
    allow(described_class).to receive(:persist_oauth_to_vault).and_return(false)
  end

  after { Thread.current[:pwn_request_runtime] = nil }

  it 'lands a rotated grant where the next hop reads it, in the runtime and the live configuration' do
    runtime = runtime_with(expired)
    provider_replies({ access_token: 'rotated-bearer', refresh_token: 'rotated-refresh', expires_in: 3600 }, catalog.to_json)
    expect(described_class.get_models(non_interactive: true)[:data].map { |row| row[:id] }).to eq(['fixture-model'])
    refresh = @requests.first
    expect(JSON.parse(refresh[:payload])).to include('grant_type' => 'refresh_token', 'refresh_token' => 'stale-refresh')
    expect(@requests.last[:headers][:authorization] || @requests.last[:headers]['Authorization']).to eq('Bearer rotated-bearer')
    expect(runtime.provider_config(:openai)[:oauth]).to include(bearer_token: 'rotated-bearer', refresh_token: 'rotated-refresh')
    expect(PWN::Config::Env.dig(:ai, :providers, :openai, :oauth)).to include(bearer_token: 'rotated-bearer', refresh_token: 'rotated-refresh')

    @now += 3600
    provider_replies({ access_token: 'third-bearer', refresh_token: 'third-refresh', expires_in: 3600 }, catalog.to_json)
    described_class.get_models(non_interactive: true)
    expect(JSON.parse(@requests.first[:payload])['refresh_token']).to eq('rotated-refresh')
  end

  it 'adopts the bearer the live configuration already renewed instead of refreshing again' do
    runtime = runtime_with(expired)
    PWN::Config::Env[:ai][:providers][:openai][:oauth] = expired.merge(bearer_token: 'live-bearer', refresh_token: 'live-refresh', expires_at: @now + 3000)
    provider_replies(catalog.to_json)
    described_class.get_models(non_interactive: true)
    expect(@requests.map { |request| request[:method] }).to eq([:get])
    expect(runtime.provider_config(:openai)[:oauth]).to include(bearer_token: 'live-bearer', refresh_token: 'live-refresh')
  end

  it 'names the OAuth error code of a refusal without the provider body' do
    runtime_with(expired)
    provider_replies(http_failure(400, { error: 'invalid_grant', error_description: 'private-fixture' }))
    expect { described_class.refresh_oauth_bearer_token(refresh_token: 'stale-refresh') }.to raise_error(RuntimeError) do |e|
      expect(e.message).to include('HTTP 400, invalid_grant')
      expect(e.message).not_to include('private-fixture')
    end
  end
end
