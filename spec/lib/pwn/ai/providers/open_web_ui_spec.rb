# frozen_string_literal: true

require 'spec_helper'
require 'net/http'
require 'tmpdir'

RSpec.shared_context 'offline Open WebUI gateway' do
  let(:engine) { { base_uri: 'https://Gateway.example:443/tenant/', key: 'fixture-existing-key', oauth: { provider: 'company-oidc' } } }
  let(:upstream) { 'fixture-upstream-only' }
  let(:session) { 'fixture-gateway-session' }
  let(:expiry) { Time.now.to_i + 3600 }
  let(:saved) { { bearer_token: session, expires_at: expiry, gateway_uri: 'https://gateway.example/tenant' } }
  let(:requests) { [] }
  let(:replies) { [] }
  let(:output) { StringIO.new }

  around do |example|
    stdout = $stdout
    stderr = $stderr
    Dir.mktmpdir('openwebui-auth-spec') do |dir|
      @vault_path = File.join(dir, 'fixture.yaml')
      example.run
    end
  ensure
    $stdout = stdout
    $stderr = stderr
  end

  before do
    $stdout = $stderr = output
    stub_const('PWN::Config::Env', { ai: { providers: { openwebui: engine } }, driver_opts: { pwn_env_path: @vault_path } })
    allow($stdin).to receive(:tty?).and_return(true)
    allow($stdout).to receive(:tty?).and_return(true)
    allow(PWN::Auth::Prompt).to receive(:mask_password).and_return(upstream)
    allow(Net::HTTP).to receive(:new).and_wrap_original do |build, *args|
      http = build.call(*args)
      allow(http).to receive(:request) do |request|
        requests << [http, request]
        status, body, headers = replies.shift || raise('unexpected HTTP request')
        response = Net::HTTPResponse::CODE_TO_OBJ.fetch(status).new('1.1', status, 'fixture')
        headers&.each { |key, value| response[key] = value }
        allow(response).to receive(:body).and_return(body)
        response
      end
      http
    end
  end
end

describe PWN::AI::Providers::OpenWebUI, 'operator gateway authentication' do
  include_context 'offline Open WebUI gateway'

  it 'refuses an explicit unattended exchange before prompting or sending anything' do
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
    expect(Net::HTTP).not_to receive(:new)
    expect { described_class.obtain_oauth_bearer_token(non_interactive: true) }.to raise_error(RuntimeError, /terminal.*sign in/i)
  end

  it 'exchanges masked input once at the configured gateway and stores only the bound session' do
    replies << ['200', JSON.generate(token: session, token_type: 'bEaReR', expires_at: expiry, profile: 'discard')]
    expect(PWN::AI::ProviderAuth).to receive(:store).with(engine: :openwebui, oauth: {}, tokens: { bearer_token: session, expires_at: expiry, gateway_uri: 'https://gateway.example/tenant' })
    ignored = { token: 'ignored-input', provider: 'ignored-provider', base_uri: 'https://ignored.example', token_uri: 'https://ignored.example/exchange' }
    expect(described_class.obtain_oauth_bearer_token(ignored)).to eq(session)
    expect(PWN::Auth::Prompt).to have_received(:mask_password).with(hash_including(prompt: %r{company-oidc.*https://gateway\.example/tenant})).once
    expect(requests.length).to eq(1)
    http, request = requests.first
    expect([http.address, http.port, http.use_ssl?, http.verify_mode, http.proxy?]).to eq(['gateway.example', 443, true, OpenSSL::SSL::VERIFY_PEER, false])
    expect([http.verify_hostname, http.max_retries]).to eq([true, 0])
    expect([request.method, request.path, request['Content-Type']]).to eq(['POST', '/tenant/api/v1/auths/oauth/company-oidc/token/exchange', 'application/json'])
    expect(JSON.parse(request.body)).to eq('token' => upstream)
    expect(request.to_hash.to_s).not_to include(upstream, session, engine[:key])
    expect(request['Authorization']).to be_nil
    expect(output.string).not_to include(upstream, session)
  end

  it 'refuses MFA challenges even alongside bearer fields and does not expose challenge details' do
    replies << ['200', JSON.generate(mfa_required: true, challenge_token: upstream, token: session, token_type: 'Bearer', expires_at: expiry)]
    expect(PWN::AI::ProviderAuth).not_to receive(:store)
    expect { described_class.obtain_oauth_bearer_token }.to raise_error(RuntimeError, /MFA.*normal Web UI/i) do |error|
      expect(error.full_message).not_to include(upstream, session)
    end
    expect(requests.length).to eq(1)
  end

  it 'discards duplicate or invalidly encoded response fields without printing parser diagnostics' do
    expect(PWN::AI::ProviderAuth).not_to receive(:store)
    good = JSON.generate(token: session, token_type: 'Bearer', expires_at: expiry)
    ["{\"#{upstream}\":0,\"#{upstream}\":1,#{good.delete_prefix('{')}", "{\"other\":\"\xFF\",".b + good.delete_prefix('{')].each do |body|
      replies << ['200', body]
      expect { described_class.obtain_oauth_bearer_token }.to raise_error(RuntimeError, /normal Web UI/i) do |error|
        expect(error.full_message).not_to include(upstream, session)
      end
    end
    expect(output.string).not_to include(upstream, session)
  end

  it 'accepts only a new, valid Bearer credential with a known future expiration' do
    good = { token: session, token_type: 'Bearer', expires_at: expiry }
    bad = [nil, [], {}, good.except(:token_type), good.except(:expires_at), good.merge(token_type: 'Basic'),
           good.merge(token: upstream), good.merge(token: "Bearer\n#{upstream}"), good.merge(token: {}), good.merge(token: ''),
           good.merge(expires_at: 'not-a-time'), good.merge(expires_at: nil), good.merge(error: upstream), good.merge(status: 'denied')]
    expect(PWN::AI::ProviderAuth).not_to receive(:store)
    (bad.map(&:to_json) + ["<html>#{upstream}</html>"]).each do |body|
      replies << ['200', body]
      expect { described_class.obtain_oauth_bearer_token }.to raise_error(RuntimeError, /normal Web UI/i) do |error|
        expect(error.full_message).not_to include(upstream, session)
      end
    end
    replies << ['200', good.merge(expires_at: Time.now.to_i - 1).to_json]
    expect { described_class.obtain_oauth_bearer_token }.to raise_error(RuntimeError, /expired.*normal Web UI/i)
    expect(output.string).not_to include(upstream, session)
  end

  it 'rejects missing, blank or multiline masked input before contacting the gateway' do
    expect(Net::HTTP).not_to receive(:new)
    expect(PWN::AI::ProviderAuth).not_to receive(:store)
    [nil, '', '  ', "first\nlast"].each do |invalid|
      allow(PWN::Auth::Prompt).to receive(:mask_password).and_return(invalid)
      expect { described_class.obtain_oauth_bearer_token }.to raise_error(RuntimeError, /your own IdP access token.*normal Web UI/i)
    end
  end

  it 'does not expose secret-bearing input or transport exception messages, even as causes' do
    engine[:oauth][:enroll] = true
    expect(PWN::AI::ProviderAuth).not_to receive(:store)
    expect(PWN::HTTP::TransparentBrowser).not_to receive(:open)
    allow(PWN::Auth::Prompt).to receive(:mask_password).and_raise(IOError, upstream)
    expect { described_class.get_models }.to raise_error(RuntimeError, /normal Web UI/i) do |error|
      expect(error.full_message).not_to include(upstream)
      expect(error.cause).to be_nil
    end
    expect(requests).to be_empty
    allow(PWN::Auth::Prompt).to receive(:mask_password).and_return(upstream)
    allow(Net::HTTP).to receive(:new).and_raise(OpenSSL::SSL::SSLError, upstream)
    expect { described_class.get_models }.to raise_error(RuntimeError, /HTTPS.*normal Web UI/i) do |error|
      expect(error.full_message).not_to include(upstream)
      expect(error.cause).to be_nil
    end
    expect(output.string).not_to include(upstream)
  end

  it 'saves only the session grant to the selected encrypted fixture and reuses it without enrollment' do
    sidecar = "#{@vault_path}.decryptor"
    cipher = OpenSSL::Cipher.new('aes-256-cbc')
    keys = { key: Base64.strict_encode64(cipher.random_key), iv: Base64.strict_encode64(cipher.random_iv) }
    PWN::Config::Env[:driver_opts][:pwn_dec_path] = sidecar
    File.write(sidecar, YAML.dump(keys))
    File.binwrite(@vault_path, PWN::Vault.encrypt_data(keys.merge(data: YAML.dump(ai: { providers: { openwebui: engine } }))))
    replies << ['200', JSON.generate(token: session, token_type: 'Bearer', expires_at: expiry, extra: upstream)]
    expect(described_class.obtain_oauth_bearer_token(upstream_token: 'ignore-me', arbitrary: 'not-for-vault')).to eq(session)
    persisted = PWN::Vault.dump(keys.merge(file: @vault_path))
    expect(persisted.dig(:ai, :providers, :openwebui, :oauth)).to eq(saved.merge(provider: 'company-oidc'))
    expect(persisted.to_s).not_to include(upstream, 'not-for-vault', 'ignore-me')
    expect(File.binread(@vault_path)).not_to include(upstream, session)
    stub_const('PWN::Config::Env', persisted)
    replies << ['200', '{"data":[]}']
    expect(described_class.get_models(non_interactive: true)).to eq([])
    expect(requests.last.last['Authorization']).to eq("Bearer #{session}")
    expect(PWN::Auth::Prompt).to have_received(:mask_password).once
  end

  it 'enrolls once on explicit opt-in and lists models with only the bound session, including the catalog fallback' do
    engine[:oauth][:enroll] = true
    expect(PWN::HTTP::TransparentBrowser).not_to receive(:open)
    replies << ['200', JSON.generate(token: session, token_type: 'Bearer', expires_at: expiry, email: 'discard')]
    replies << ['200', JSON.generate(data: [{ id: 'first' }])]
    expect(described_class.get_models).to eq([{ id: 'first' }])
    expect(engine[:oauth]).to eq(provider: 'company-oidc', enroll: true, bearer_token: session, expires_at: expiry, gateway_uri: 'https://gateway.example/tenant')
    engine[:base_uri] = 'https://gateway.example/tenant'
    allow($stdin).to receive(:tty?).and_return(false)
    replies << ['200', '{}'] << ['200', JSON.generate(models: [{ name: 'second' }])]
    expect(described_class.get_models).to eq([{ name: 'second' }])
    expect(PWN::Auth::Prompt).to have_received(:mask_password).once
    expected = [
      ['POST', '/tenant/api/v1/auths/oauth/company-oidc/token/exchange'],
      ['GET', '/tenant/api/v1/models'], ['GET', '/tenant/api/v1/models'], ['GET', '/tenant/ollama/api/tags']
    ]
    expect(requests.map { |_, r| [r.method, r.path] }).to eq(expected)
    requests.drop(1).each do |http, req|
      expect([http.address, http.port, http.use_ssl?, req['Authorization'], req.body]).to eq(['gateway.example', 443, true, "Bearer #{session}", nil])
      expect([req.path, req.to_hash].to_s).not_to include(upstream, engine[:key])
    end
    expect(output.string).not_to include(upstream, session)
  end

  it 'retains the legacy HTTP gateway key or JWT with disabled, empty or provider-only OAuth settings' do
    engine[:base_uri] = 'http://gateway.example/tenant'
    expect(Net::HTTP).not_to receive(:new)
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
    allow(PWN::HTTP::TransparentBrowser).to receive(:open).and_return(browser: RestClient)
    allow(RestClient::Request).to receive(:execute) do |request|
      expect([request[:method], request[:url], request[:headers][:authorization]]).to eq([:get, 'http://gateway.example/tenant/api/v1/models', "Bearer #{engine[:key]}"])
      JSON.generate(data: [{ id: 'legacy' }])
    end
    template = { enroll: false, provider: nil, bearer_token: nil, expires_at: nil, gateway_uri: nil }
    [nil, false, template, { provider: 'company-oidc' }, { enroll: 'true', provider: 'company-oidc' }].each do |mode|
      engine[:oauth] = mode
      expect(described_class.get_models(non_interactive: true)).to eq([{ id: 'legacy' }])
    end
  end

  it 'rejects invalid gateway URIs and provider path segments before reading masked input' do
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
    expect(Net::HTTP).not_to receive(:new)
    [nil, '/relative', 'http://gateway.example', "https://user:#{upstream}@gateway.example/", 'https://@gateway.example',
     "https://gateway.example/?from=#{upstream}", 'https://gateway.example/#', 'https://gateway.example:0/', 'https://gateway.example:65536/',
     'https://gateway.example/one/../two', 'https://gateway.example/%2e%2e', 'https://gateway.example//other', 'https://gateway.example/a%2fb'].each do |base|
      engine[:base_uri] = base
      expect { described_class.obtain_oauth_bearer_token }.to raise_error(RuntimeError, /HTTPS.*normal Web UI/i) do |error|
        expect(error.full_message).not_to include(upstream)
      end
    end
    engine[:base_uri] = 'https://gateway.example/'
    [nil, '', '.', '..', 'one/two', '%2f', 'x?y', 'x#y', 'https://other.example', "bad\nprovider", "\xFF".b.force_encoding('UTF-8')].each do |invalid|
      engine[:oauth][:provider] = invalid
      expect { described_class.obtain_oauth_bearer_token(provider: 'ignore-me') }.to raise_error(RuntimeError, /oauth.provider.*normal Web UI/i)
    end
  end

  it 'requires a configured provider even for Boolean opt-in, and never enrolls without a foreground terminal' do
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
    expect(PWN::HTTP::TransparentBrowser).not_to receive(:open)
    expect(Net::HTTP).not_to receive(:new)
    engine[:oauth] = true
    expect { described_class.get_models(provider: 'ignored') }.to raise_error(RuntimeError, /oauth.provider.*normal Web UI/i)
    engine[:oauth] = { enroll: true, provider: 'company-oidc' }
    expect { described_class.get_models(non_interactive: true) }.to raise_error(RuntimeError, /terminal.*sign in/i)
    allow($stdin).to receive(:tty?).and_return(false)
    expect { described_class.get_models }.to raise_error(RuntimeError, /terminal.*sign in/i)
  end

  it 'stops on a disabled, denied, limited or redirecting exchange without a second request or key fallback' do
    engine[:oauth][:enroll] = true
    expect(PWN::AI::ProviderAuth).not_to receive(:store)
    expect(PWN::HTTP::TransparentBrowser).not_to receive(:open)
    %w[301 302 303 307 308 400 401 403 404 429 500].each do |status|
      requests.clear
      replies << [status, "disabled, MFA, invalid or denied: #{upstream}", { 'Location' => "https://other.example/#{upstream}" }]
      expect { described_class.get_models }.to raise_error(RuntimeError, /HTTP #{status}.*normal Web UI/i) do |error|
        expect(error.full_message).not_to include(upstream)
      end
      expect(requests.map { |http, req| [http.address, req.method] }).to eq([['gateway.example', 'POST']])
    end
    expect(output.string).not_to include(upstream)
  end

  it 'rejects a stored session for another host, port or path, a missing binding or a downgrade' do
    engine[:oauth].merge!(saved).merge!(enroll: true)
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
    expect(PWN::HTTP::TransparentBrowser).not_to receive(:open)
    expect(Net::HTTP).not_to receive(:new)
    %w[https://other.example/tenant https://gateway.example:8443/tenant https://gateway.example/other http://gateway.example/tenant].each do |base|
      engine[:base_uri] = base
      expect { described_class.get_models }.to raise_error(RuntimeError, /normal Web UI/i)
    end
    engine[:base_uri] = saved[:gateway_uri]
    engine[:oauth].delete(:gateway_uri)
    expect { described_class.get_models }.to raise_error(RuntimeError, /not bound.*normal Web UI/i)
  end

  it 'does not send, auto-renew or replace an expired or malformed cached session' do
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
    expect(PWN::HTTP::TransparentBrowser).not_to receive(:open)
    expect(Net::HTTP).not_to receive(:new)
    engine[:oauth].merge!(saved).merge!(enroll: true, expires_at: Time.now.to_i)
    expect { described_class.get_models }.to raise_error(RuntimeError, /expired.*normal Web UI/i)
    engine[:oauth][:expires_at] = nil
    expect { described_class.get_models }.to raise_error(RuntimeError, /expiration.*normal Web UI/i)
    engine[:oauth].merge!(saved).merge!(bearer_token: "bad\nvalue")
    expect { described_class.get_models }.to raise_error(RuntimeError, /bearer.*normal Web UI/i)
  end

  it 'does not forward a gateway bearer to a redirect, retry a rejected session, or print the response' do
    engine[:oauth].merge!(saved)
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
    expect(PWN::HTTP::TransparentBrowser).not_to receive(:open)
    %w[301 302 303 307 308 401 403].each do |status|
      requests.clear
      replies << [status, session, { 'Location' => "https://other.example/#{session}" }]
      expect { described_class.get_models }.to raise_error(RuntimeError, /session.*HTTP #{status}.*normal Web UI/i) do |error|
        expect(error.full_message).not_to include(session)
      end
      expect(requests.map { |http, req| [http.address, req.method, req['Authorization']] }).to eq([['gateway.example', 'GET', "Bearer #{session}"]])
    end
    expect(output.string).not_to include(session)
  end

  it 'reports a malformed authenticated catalog instead of silently returning nil after the fallback' do
    engine[:oauth].merge!(saved)
    replies << ['200', '{}'] << ['200', JSON.generate(message: session)]
    expect { described_class.get_models }.to raise_error(RuntimeError, /model catalog.*normal Web UI/i) do |error|
      expect(error.full_message).not_to include(session)
    end
    expect(requests.map { |_, req| req.path }).to eq(['/tenant/api/v1/models', '/tenant/ollama/api/tags'])
  end

  it 'gets a catalog detail with the bound session and uses the same-origin lists for an absent detail' do
    engine[:oauth].merge!(saved)
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
    expect(PWN::HTTP::TransparentBrowser).not_to receive(:open)
    replies << ['200', '{"id":"org/model:tag","status":"ready"}']
    expect(described_class.get_model(name: 'org/model:tag', timeout: 7)).to eq(id: 'org/model:tag', status: 'ready')
    expect(requests.first.first.read_timeout).to eq(7)
    replies << ['404', 'unknown detail'] << ['200', '{"data":[]}'] << ['200', '{"models":[{"name":"other"}]}']
    expect(described_class.get_model(name: 'other')).to eq(name: 'other')
    replies << ['404', 'unknown detail']
    expect(described_class.get_model(name: 'missing', fallback: false)).to be_nil
    paths = %w[api/v1/models/org%2Fmodel%3Atag api/v1/models/other api/v1/models ollama/api/tags api/v1/models/missing]
    expect(requests.map { |_, req| req.path }).to eq(paths.map { |path| "/tenant/#{path}" })
    requests.each { |http, req| expect([http.address, req.method, req['Authorization']]).to eq(['gateway.example', 'GET', "Bearer #{session}"]) }
  end

  it 'does not prompt, fall back to a key or suppress sign-in instructions for a failed catalog detail' do
    engine[:oauth][:enroll] = true
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
    expect(PWN::HTTP::TransparentBrowser).not_to receive(:open)
    expect { described_class.get_model(name: 'fixture') }.to raise_error(RuntimeError, /terminal.*sign in/i)
    engine[:oauth].merge!(saved).merge!(expires_at: 0)
    expect { described_class.get_model(name: 'fixture') }.to raise_error(RuntimeError, /expired.*normal Web UI/i)
    expect(requests).to be_empty
    engine[:oauth].merge!(saved)
    replies << ['302', session, { 'Location' => 'https://other.example/fixture' }]
    expect { described_class.get_model(name: 'fixture') }.to raise_error(RuntimeError, /HTTP 302.*normal Web UI/i)
    expect(requests.map { |_, req| req.path }).to eq(['/tenant/api/v1/models/fixture'])
  end

  it 'never uses model identifiers as paths outside the authenticated catalog' do
    engine[:oauth].merge!(saved)
    expect(PWN::HTTP::TransparentBrowser).not_to receive(:open)
    ['..', '../other', '%2e%2e%2fother', 'a\\..\\other'].each do |name|
      replies << ['200', JSON.generate(data: [{ id: name }])]
      expect(described_class.get_model(name: name)).to eq(id: name)
    end
    expect(requests.map { |_, req| req.path }.uniq).to eq(['/tenant/api/v1/models'])
  end
end

describe PWN::AI::Providers::OpenWebUI, 'operator gateway authentication: catalog fallback' do
  include_context 'offline Open WebUI gateway'

  let(:not_found) { ['404', '{"detail":"Not Found"}'] }

  before do
    engine[:oauth].merge!(saved).merge!(enroll: true)
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
    expect(PWN::HTTP::TransparentBrowser).not_to receive(:open)
  end

  def expect_session_gets(*paths)
    expected = paths.map { |path| ['GET', "https://gateway.example/tenant/#{path}", "Bearer #{session}"] }
    expect(requests.map { |_, req| [req.method, req.uri.to_s, req['Authorization']] }).to eq(expected)
  end

  it 'reads tags with the bound session when the primary list returns HTTP 404' do
    replies << not_found << ['200', '{"models":[{"name":"fixture"}]}']
    expect(described_class.get_models).to eq([{ name: 'fixture' }])
    expect_session_gets('api/v1/models', 'ollama/api/tags')
  end

  it 'returns a valid empty primary list without reading tags' do
    replies << ['200', '{"models":[]}']
    expect(described_class.get_models).to eq([])
    expect_session_gets('api/v1/models')
  end

  [['404', '{"detail":"Not Found"}'], ['200', '{"data":[{"id":"other"}]}']].each do |status, body|
    it "looks up a tag when the detail is missing and the primary list has no matching row (HTTP #{status})" do
      replies << not_found << [status, body] << ['200', '{"models":[{"name":"other"},{"name":"fixture"}]}']
      expect(described_class.get_model(name: 'fixture')).to eq(name: 'fixture')
      expect_session_gets('api/v1/models/fixture', 'api/v1/models', 'ollama/api/tags')
    end
  end

  %w[401 403 302 503].each do |status|
    it "stops detail lookup if its primary list refuses or redirects the session (HTTP #{status})" do
      replies << not_found << [status, '{"detail":"Not Found"}', { 'Location' => 'https://other.example/tags' }]
      expect { described_class.get_model(name: 'fixture') }.to raise_error(RuntimeError, /HTTP #{status}.*normal Web UI/i)
      expect_session_gets('api/v1/models/fixture', 'api/v1/models')
    end
  end

  it 'does not treat a denied catalog response as a missing list' do
    replies << ['200', '{"status":"denied"}']
    expect { described_class.get_models }.to raise_error(RuntimeError, /session request failed.*normal Web UI/i)
    expect_session_gets('api/v1/models')
  end

  it 'reports the final tag route refusal when both lists return HTTP 404' do
    replies << not_found << not_found
    expect { described_class.get_models }.to raise_error(RuntimeError, /HTTP 404.*normal Web UI/i)
    expect_session_gets('api/v1/models', 'ollama/api/tags')
  end

  it 'rechecks the session expiration before sending the fallback GET' do
    allow(Time).to receive(:now) { requests.empty? ? Time.at(expiry - 1) : Time.at(expiry) }
    replies << not_found
    expect { described_class.get_models }.to raise_error(RuntimeError, /expired.*normal Web UI/i)
    expect_session_gets('api/v1/models')
  end
end

describe PWN::AI::Providers::OpenWebUI, 'operator gateway authentication limits' do
  include_context 'offline Open WebUI gateway'

  it 'aborts a slow exchange before the full body arrives even when individual reads make progress' do
    stub_const('PWN::AI::Providers::OpenWebUI::GATEWAY_TIMEOUT', 0.1)
    remaining = JSON.generate(token: session, token_type: 'Bearer', expires_at: expiry).chars
    allow(replies).to receive(:shift) do
      body = +''
      until remaining.empty?
        body << remaining.shift
        sleep 0.01
      end
      ['200', body]
    end
    allow(PWN::AI::ProviderAuth).to receive(:store)

    expect { described_class.obtain_oauth_bearer_token }.to raise_error(RuntimeError, /HTTPS.*normal Web UI/i) do |error|
      expect(error.cause).to be_nil
    end
    expect(remaining).not_to be_empty
    expect(requests.map { |_, request| request.method }).to eq(['POST'])
    expect(PWN::AI::ProviderAuth).not_to have_received(:store)
  end

  { obtain_oauth_bearer_token: {}, get_models: {}, get_model: { name: 'fixture' } }.each do |operation, args|
    it "honors the configured noninteractive restriction for #{operation} even when the caller permits prompts" do
      engine[:oauth].merge!(enroll: true, non_interactive: true)
      expect(PWN::Auth::Prompt).not_to receive(:mask_password)
      expect(Net::HTTP).not_to receive(:new)
      expect(PWN::HTTP::TransparentBrowser).not_to receive(:open)
      expect { described_class.public_send(operation, args.merge(non_interactive: false)) }.to raise_error(RuntimeError, /terminal.*sign in/i)
    end
  end

  it 'still reads the catalog with a bound session under the configured noninteractive restriction' do
    engine[:oauth].merge!(saved).merge!(enroll: true, non_interactive: true)
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
    replies << ['200', '{"data":[]}']
    expect(described_class.get_models).to eq([])
    expect(requests.map { |_, req| [req.method, req['Authorization']] }).to eq([['GET', "Bearer #{session}"]])
  end

  it 'does not prompt for a missing gateway key when configured for noninteractive use' do
    engine.delete(:key)
    engine[:oauth] = { non_interactive: true }
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
    expect(Net::HTTP).not_to receive(:new)
    expect { described_class.get_models(non_interactive: false) }.to raise_error(/Open WebUI API key missing/)
  end
end

describe PWN::AI::Providers::OpenWebUI do
  [false, true].each do |quiet|
    it "raises an actionable exhausted 429 instead of parsing error text (quiet=#{quiet})" do
      stub_const('PWN::Config::Env', { ai: { providers: { openwebui: { model: 'fixture', base_uri: 'http://example.test', key: 'fixture-key' } } } })
      allow(PWN::HTTP::TransparentBrowser).to receive(:open).and_return(browser: RestClient)
      response = instance_double(RestClient::Response, code: 429, body: 'rate limit exceeded', to_s: 'rate limit exceeded', headers: { retry_after: '2' })
      allow(RestClient::Request).to receive(:execute).and_raise(RestClient::TooManyRequests.new(response))
      allow(described_class).to receive(:sleep)
      allow(described_class).to receive(:rand).and_return(0.5)
      allow(PWN::AI::HttpRetry).to receive(:report_event)
      described_class.instance_variable_set(:@strict_system_cache, nil)
      expect do
        described_class.chat_with_tools(messages: [{ role: 'user', content: 'hello' }], quiet: quiet)
      end.to raise_error(RuntimeError, /Open WebUI.*429.*rate limit exceeded/)
      expect(RestClient::Request).to have_received(:execute).exactly(6).times
      expect(described_class).to have_received(:sleep).with(2.5).exactly(4).times
    end
  end

  it 'should display information for authors' do
    authors_response = PWN::AI::Providers::OpenWebUI
    expect(authors_response).to respond_to :authors
  end

  it 'should display information for existing help method' do
    help_response = PWN::AI::Providers::OpenWebUI
    expect(help_response).to respond_to :help
  end

  it 'omits format:json when tools present unless engine[:format] set (0.2)' do
    engine = { model: 'test', num_ctx: 2048, keep_alive: '1m', temp: 0.1, tool_temp: 0.1 }
    allow(PWN::Config::Env).to receive(:[]).and_call_original
    allow(PWN::Config::Env).to receive(:[]).with(:ai).and_return({ providers: { openwebui: engine }, active: 'openwebui' })
    captured = nil
    allow(described_class).to receive(:openwebui_rest_call) do |**kwargs|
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
    allow(PWN::Config::Env).to receive(:[]).with(:ai).and_return({ providers: { openwebui: engine }, active: 'openwebui' })

    captured = nil
    allow(described_class).to receive(:openwebui_rest_call) do |**kwargs|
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
    allow(described_class).to receive(:openwebui_rest_call) do |**kwargs|
      captured_chat = kwargs[:http_body]
      '{"choices":[{"message":{"role":"assistant","content":"hi"}}]}'
    end
    described_class.chat(request: 'hello', model: 'test')
    expect(captured_chat[:stream]).to be true
  end

  it 'merges later system and developer messages into one leading system message' do
    engine = { model: 'mini-mythos-mission-ready', num_ctx: 2048, keep_alive: '1m', temp: 0.1, tool_temp: 0.1 }
    allow(PWN::Config::Env).to receive(:[]).and_call_original
    allow(PWN::Config::Env).to receive(:[]).with(:ai).and_return({ providers: { openwebui: engine }, active: 'openwebui' })
    captured = nil
    allow(described_class).to receive(:openwebui_rest_call) do |**kwargs|
      captured = kwargs[:http_body]
      '{"message":{"role":"assistant","content":"ok"}}'
    end
    described_class.chat_with_tools(
      messages: [
        { role: 'system', content: 'operator rules' },
        { role: 'user', content: 'hello' },
        { role: 'system', content: 'ENGAGEMENT MEMORY\nnotes' },
        { role: 'developer', content: 'mid-turn reminder' },
        { role: 'assistant', content: '', tool_calls: [{ id: 'c1', type: 'function', function: { name: 'shell', arguments: '{"cmd":"id"}' } }] }
      ],
      model: 'mini-mythos-mission-ready'
    )
    roles = captured[:messages].map { |row| row[:role] }
    expect(roles).to eq(%w[system user assistant])
    expect(captured[:messages][0][:content]).to include('operator rules')
    expect(captured[:messages][0][:content]).to include('ENGAGEMENT MEMORY')
    expect(captured[:messages][0][:content]).to include('mid-turn reminder')
    expect(captured[:messages][2][:tool_calls].first[:function][:arguments]).to eq({ cmd: 'id' })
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
      :assemble_openwebui_stream,
      body: body,
      rest_call: 'api/chat'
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
      :assemble_openwebui_stream,
      body: body,
      rest_call: 'api/chat'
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
      :assemble_openwebui_stream,
      body: body,
      rest_call: 'api/v1/chat/completions'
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
      :assemble_openwebui_stream,
      body: body,
      rest_call: 'api/v1/chat/completions'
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
      :assemble_openwebui_stream,
      body: body,
      rest_call: 'api/chat'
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
      :assemble_openwebui_stream,
      body: body,
      rest_call: 'api/chat'
    )
    parsed = JSON.parse(out, symbolize_names: true)
    expect(parsed.dig(:message, :content)).to eq('')
    expect(parsed.dig(:message, :tool_calls, 0, :function, :name)).to eq('shell')
  end

  it 'raises a clear error on non-2xx stream instead of NoMethodError/nil' do
    engine = { model: 'test', base_uri: 'http://127.0.0.1:9', key: 'k', num_ctx: 2048, keep_alive: '1m', temp: 0.1 }
    allow(PWN::Config::Env).to receive(:[]).and_call_original
    allow(PWN::Config::Env).to receive(:[]).with(:ai).and_return({ providers: { openwebui: engine }, active: 'openwebui' })

    # Simulate the stream path's error object without needing a live HTTP stack:
    # openwebui_rest_call must raise (not return nil) so chat_with_tools cannot
    # collapse into a silent empty agent reply.
    allow(described_class).to receive(:openwebui_rest_call).and_return(nil)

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
      described_class.send(:assemble_openwebui_stream, body: '', rest_call: 'api/chat')
    end.to raise_error(RuntimeError, /incomplete stream.*no payloads/)
  end

  it 'normalizes string function.arguments into objects before openwebui_rest_call' do
    engine = { model: 'test', num_ctx: 2048, keep_alive: '1m', temp: 0.1, tool_temp: 0.1 }
    allow(PWN::Config::Env).to receive(:[]).and_call_original
    allow(PWN::Config::Env).to receive(:[]).with(:ai).and_return({ providers: { openwebui: engine }, active: 'openwebui' })
    captured = nil
    allow(described_class).to receive(:openwebui_rest_call) do |**kwargs|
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

describe PWN::AI::Providers::OpenWebUI, 'binary stream display recovery' do
  let(:previews) { [] }

  around do |example|
    previous = Thread.current[:pwn_stream_preview]
    Thread.current[:pwn_stream_preview] = ->(*args) { previews << args }
    example.run
  ensure
    Thread.current[:pwn_stream_preview] = previous
  end

  it 'recovers only visible assistant text, without returning a provider response' do
    event = JSON.generate(message: { role: 'assistant', thinking: 'private', content: 'Café' }, done: true)
    wire = "\uFEFF#{event}".b.freeze
    expect { described_class.send(:assemble_openwebui_stream, body: wire, rest_call: 'ollama/api/chat') }.to raise_error(RuntimeError, /display.only/i)
    expect(previews).to eq([['Open WebUI', 'Café', false]])
    expect(wire.encoding).to eq(Encoding::BINARY)
  end

  it 'reports an SSE action without displaying its arguments or returning it to the caller' do
    delta = { role: 'assistant', content: 'Résumé', function_call: { name: 'fixture', arguments: 'private' } }
    event = JSON.generate(choices: [{ delta: delta, finish_reason: 'function_call' }])
    wire = "data: #{event}\r\n\r\ndata: [DONE]\r\n\r\n".b
    expect { described_class.send(:assemble_openwebui_stream, body: wire, rest_call: 'api/v1/chat/completions') }.to raise_error(RuntimeError, /display.only/i)
    expect(previews).to eq([['Open WebUI', 'Résumé', true]])
  end

  it 'does not preview invalid bytes or an incomplete reply' do
    wire = JSON.generate(message: { content: 'Café' }, done: false).b
    expect { described_class.send(:assemble_openwebui_stream, body: wire + "\xFF".b, rest_call: 'ollama/api/chat') }.to raise_error(RuntimeError, /invalid UTF-8/)
    expect { described_class.send(:assemble_openwebui_stream, body: wire, rest_call: 'ollama/api/chat') }.to raise_error(RuntimeError, /incomplete/)
    expect(previews).to be_empty
  end
end
