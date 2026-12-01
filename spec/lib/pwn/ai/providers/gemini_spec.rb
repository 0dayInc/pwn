# frozen_string_literal: true

require 'spec_helper'
require 'net/http'
require 'stringio'

RSpec.shared_examples 'Gemini foreground detail outcomes' do
  subject(:detail) { described_class.get_model(name: 'fixture', non_interactive: false) }

  it 'reports local cancellation before opening a listener or using the key' do
    expect($stdin).to receive(:gets).once.and_return(nil)
    expect(TCPServer).not_to receive(:open)
    expect { detail }.to raise_error('Gemini OAuth enrollment declined')
    expect(wire).to be_empty
  end

  it 'reports provider denial without a second enrollment or catalog request' do
    delivery[:params] = { 'error' => 'access_denied' }
    expect { detail }.to raise_error('Google denied Gemini OAuth consent')
    expect(authorizations.size).to eq(1)
    expect(wire).to be_empty
  end

  it 'reports a refused code exchange without retrying enrollment or using the key' do
    token_reply.replace([400, {}, 'fixture-private-error'])
    expect { detail }.to raise_error('Gemini OAuth token request refused (HTTP 400)')
    expect(authorizations.size).to eq(1)
    expect(wire.map { |request| [request[:method], request[:path]] }).to eq([%w[POST /token]])
  end

  it 'reports a refused refresh regardless of prompt policy' do
    oauth[:refresh_token] = 'fixture-refresh'
    token_reply[0] = 403
    expect($stdin).not_to receive(:gets)
    expect { described_class.get_model(name: 'fixture') }.to raise_error('Gemini OAuth token request refused (HTTP 403)')
    oauth[:non_interactive] = true
    expect { described_class.get_model(name: 'fixture', non_interactive: false) }.to raise_error('Gemini OAuth token request refused (HTTP 403)')
    oauth[:non_interactive] = false
    expect { detail }.to raise_error('Gemini OAuth token request refused (HTTP 403)')
    expect(wire.map { |request| request[:path] }).to eq(%w[/token /token /token])
  end

  it 'returns the enrolled detail and ordinary nil for an absent model' do
    read_reply[2] = catalog[:models].first.to_json
    expect(detail).to eq(catalog[:models].first)
    read_reply[2] = catalog.to_json
    expect(described_class.get_model(name: 'missing', non_interactive: false)).to be_nil
    expect(authorizations.size).to eq(1)
    expect(wire.map { |request| request[:path] }).to eq(%w[/token /v1beta/models/fixture /v1beta/models/missing /v1beta/models])
  end

  it 'keeps a legacy API-key lookup a normal miss when neither route exists' do
    engine.delete(:oauth)
    read_reply[0] = 404
    expect(detail).to be_nil
    expect(wire.map { |r| r[:path] }).to eq(%w[/v1beta/models/fixture /v1beta/models])
    expect(wire.map { |r| r[:headers]['x-goog-api-key'] }).to all(eq(['fixture-key']))
  end
end

RSpec.shared_examples 'Gemini model lookup outcomes' do
  let(:detail_reply) { [200, {}, catalog[:models].first.to_json] }
  let(:catalog_reply) { ->(item) { item[:path] == '/v1beta/models' ? read_reply : detail_reply } }

  it 'returns nil without a prompt or request for an unconfigured key or provider' do
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
    expect(TCPServer).not_to receive(:open)
    engine.clear
    expect(described_class.get_model(name: 'fixture')).to be_nil
    PWN::Config::Env[:ai].delete(:gemini)
    expect(described_class.get_model(name: 'fixture')).to be_nil
    expect(wire).to be_empty
  end

  it 'looks up the list row after an authenticated detail 404' do
    detail_reply.replace([404, {}, 'fixture-missing'])
    expect(described_class.get_model(name: 'models/fixture')).to eq(catalog[:models].first)
    expect(wire.map { |r| r[:path] }).to eq(%w[/v1beta/models/fixture /v1beta/models])
    expect(wire.map { |r| r[:headers]['authorization'] }).to all(eq(['Bearer fixture-access']))
  end

  it 'returns nil without listing on a detail 404 when fallback is false' do
    detail_reply[0] = 404
    expect(described_class.get_model(name: 'fixture', fallback: false)).to be_nil
    expect(wire.map { |r| r[:path] }).to eq(['/v1beta/models/fixture'])
  end

  context 'when the grant is removed after the detail request' do
    let(:catalog_reply) do
      lambda do |item|
        next read_reply if item[:path] == '/v1beta/models'

        engine.delete(:oauth)
        [404, {}, 'fixture-missing']
      end
    end

    it 'does not switch to a key or prompt for the list fallback' do
      expect(PWN::Auth::Prompt).not_to receive(:mask_password)
      expect(TCPServer).not_to receive(:open)
      expect(described_class.get_model(name: 'fixture', non_interactive: false)).to be_nil
      expect(wire.map { |r| [r[:path], r[:headers]['authorization']] }).to eq([['/v1beta/models/fixture', ['Bearer fixture-access']]])
    end
  end

  it 'reports a list denial after a detail miss' do
    detail_reply[0] = 404
    read_reply.replace([403, {}, 'fixture-private-note'])
    expect { described_class.get_model(name: 'fixture') }.to raise_error('Gemini catalog request refused (HTTP 403)') { |error| expect(error.cause).to be_nil }
    expect(wire.map { |r| r[:path] }).to eq(%w[/v1beta/models/fixture /v1beta/models])
  end

  it 'uses only the fixed list for names outside the direct model identifier grammar' do
    row = { name: 'models/fixture', aliases: ['family/edition', 'Fixture Preview', 'fixture+preview'] }
    read_reply[2] = { models: [row] }.to_json
    names = ['models/family/edition', 'Fixture Preview', 'fixture+preview', ' fixture ']
    names.each { |name| expect(described_class.get_model(name: name)).to eq(row) }
    expect(wire.map { |r| [r[:host], r[:path]] }).to eq(Array.new(names.size, ['generativelanguage.googleapis.com', '/v1beta/models']))
  end

  it 'distinguishes an empty fallback list from an invalid catalog response' do
    detail_reply[0] = 404
    read_reply[2] = { models: [] }.to_json
    expect(described_class.get_model(name: 'fixture')).to be_nil
    read_reply[2] = { models: 'fixture-note' }.to_json
    expect { described_class.get_model(name: 'fixture') }.to raise_error('Invalid Gemini model list response') { |error| expect(error.cause).to be_nil }
  end

  it 'keeps the existing bare array fallback for model details' do
    detail_reply[0] = 404
    read_reply[2] = catalog[:models].to_json
    expect(described_class.get_model(name: 'fixture')).to eq(catalog[:models].first)
  end

  it 'makes no request for an unusual name when fallback is false' do
    expect(described_class.get_model(name: 'Fixture Preview', fallback: false)).to be_nil
    expect(wire).to be_empty
  end

  it 'keeps a normal versioned model identifier on the direct route' do
    row = { name: 'models/fixture-2.5_preview' }
    detail_reply[2] = row.to_json
    expect(described_class.get_model(name: row[:name], fallback: false)).to eq(row)
    expect(wire.map { |r| r[:path] }).to eq(['/v1beta/models/fixture-2.5_preview'])
  end

  [401, 403].each do |status|
    it "reports an authenticated detail HTTP #{status} without listing or exposing the response" do
      detail_reply.replace([status, {}, 'fixture-private-note'])
      expect { described_class.get_model(name: 'fixture') }.to raise_error("Gemini catalog request refused (HTTP #{status})") do |error|
        expect(error.cause).to be_nil
      end
      expect(wire.map { |r| [r[:path], r[:headers]['authorization']] }).to eq([['/v1beta/models/fixture', ['Bearer fixture-access']]])
    end
  end
end

RSpec.shared_examples 'Gemini model list schema' do
  it 'accepts an explicitly empty model list' do
    read_reply[2] = { models: [] }.to_json
    expect(described_class.get_models).to eq([])
  end

  it 'rejects wrong list envelopes or non-model rows with the same sanitized error', :aggregate_failures do
    [nil, [], 'fixture-note', {}, { models: 'fixture-note' }, { models: {} }, { models: nil },
     { models: [catalog[:models].first, 'fixture-note'] }, { models: [{ description: 'fixture-note' }] }, { models: [{ name: 12 }] }].each do |payload|
      read_reply[2] = payload.to_json
      expect { described_class.get_models }.to raise_error('Invalid Gemini model list response') { |error| expect(error.cause).to be_nil }
    end
  end
end

RSpec.shared_examples 'Gemini catalog retries' do
  let(:expiry) { Time.utc(2030, 1, 1) }

  before do
    oauth.merge!(expires_at: expiry.to_i, enroll: true, client_id: 'fixture-id', client_secret: 'fixture-secret')
    allow(Time).to receive(:now).and_return(expiry - 1)
    allow($stdin).to receive(:tty?).and_return(true)
    allow($stdout).to receive(:tty?).and_return(true)
    expect($stdin).not_to receive(:gets)
    expect(TCPServer).not_to receive(:open)
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
  end

  it 'silently renews a bearer that expires during rate-limit backoff before retrying the read' do
    oauth[:refresh_token] = 'fixture-refresh'
    read_reply[0] = 429
    expect(described_class).to receive(:sleep).twice do
      next if wire.one? # The first retry is still within the original grant's lifetime.

      allow(Time).to receive(:now).and_return(expiry)
      read_reply[0] = 200
    end

    expect(described_class.get_models).to eq(catalog[:models])
    expect(wire.map { |r| r[:path] }).to eq(%w[/v1beta/models /v1beta/models /token /v1beta/models])
    expect(wire.map { |r| r[:headers]['authorization'] }).to eq([['Bearer fixture-access'], ['Bearer fixture-access'], nil, ['Bearer fixture-new-access']])
    expect(URI.decode_www_form(wire[2][:body]).to_h).to include('grant_type' => 'refresh_token', 'scope' => scope)
    expect(wire.map { |r| r[:headers]['x-goog-api-key'] }).to all(be_nil)
  end

  it 'stops rather than selecting the configured API key when the OAuth settings are removed during backoff' do
    read_reply[0] = 429
    expect(described_class).to receive(:sleep).once do
      engine.delete(:oauth)
      read_reply[0] = 200
    end
    expect { described_class.get_models }.to raise_error(/bearer is missing or expired/)
    expect(wire.map { |r| [r[:path], r[:headers]['x-goog-api-key']] }).to eq([['/v1beta/models', nil]])
  end

  it 'does not send a refreshed grant that has already expired by the time it is stored' do
    oauth[:refresh_token] = 'fixture-refresh'
    token_reply[2] = grant.merge(expires_in: 1).to_json
    read_reply[0] = 429
    expect(described_class).to receive(:sleep).once do
      allow(Time).to receive(:now) { oauth[:bearer_token] == grant[:access_token] ? expiry + 1 : expiry }
      read_reply[0] = 200
    end
    expect { described_class.get_models }.to raise_error(/grant expired before the catalog request/)
    expect(wire.map { |r| r[:path] }).to eq(%w[/v1beta/models /token])
  end

  it 'disables implicit HTTP retries that would bypass the bearer expiry check' do
    expect(described_class.get_models).to eq(catalog[:models])
    expect(wire.map { |r| r[:transport_retries] }).to eq([0])
  end

  context 'after a read timeout' do
    let(:catalog_reply) do
      lambda do |_item|
        if wire.one?
          allow(Time).to receive(:now).and_return(expiry)
          raise Net::ReadTimeout
        end
        read_reply
      end
    end

    it 'stops when the bearer expired without a refresh grant, even on an interactive terminal' do
      expect { described_class.get_models }.to raise_error(/expired.*refresh/i)
      expect(wire.map { |r| [r[:path], r[:headers]['authorization']] }).to eq([['/v1beta/models', ['Bearer fixture-access']]])
    end
  end
end

describe PWN::AI::Providers::Gemini, 'model catalog' do
  describe '.get_models authentication' do
    let(:oauth) { { bearer_token: 'fixture-access', quota_project: 'fixture-project' } }
    let(:engine) { { key: 'fixture-key', oauth: oauth } }
    let(:wire) { [] }
    let(:catalog) { { models: [{ name: 'models/fixture' }] } }
    let(:scope) { 'https://www.googleapis.com/auth/generative-language.retriever' }
    let(:grant) { { access_token: 'fixture-new-access', token_type: 'Bearer', expires_in: 3600, scope: scope } }
    let(:read_reply) { [200, {}, JSON.generate(catalog)] }
    let(:catalog_reply) { ->(_item) { read_reply } }
    let(:token_reply) { [200, {}, JSON.generate(grant)] }
    let(:rest_log) { StringIO.new }

    before do
      stub_const('PWN::Config::Env', { ai: { providers: { gemini: engine } }, driver_opts: { pwn_env_path: File.join(@pwn_spec_backup_root, 'absent.yaml') } })
      allow(RestClient).to receive(:log).and_return(rest_log)

      allow_any_instance_of(Net::HTTP).to receive(:start) { |http, &block| block.call(http) }
      allow_any_instance_of(Net::HTTP).to receive(:request) do |http, request, _body = nil, &block|
        item = { host: http.address, path: request.path, method: request.method, headers: request.to_hash, body: request.body_stream&.read || request.body, tls: http.verify_mode, transport_retries: http.max_retries }
        wire << item
        status, headers, body = http.address == 'oauth2.googleapis.com' ? token_reply : catalog_reply.call(item)
        lines = headers.map { |name, value| "#{name}: #{value}\r\n" }.join
        io = Net::BufferedIO.new(StringIO.new("HTTP/1.1 #{status} Fixture\r\n#{lines}Content-Length: #{body.bytesize}\r\n\r\n#{body}"))
        response = Net::HTTPResponse.read_new(io)
        response.reading_body(io, true) { block&.call(response) }
        response
      end
    end

    it_behaves_like 'Gemini catalog retries'
    it_behaves_like 'Gemini model lookup outcomes'
    it_behaves_like 'Gemini model list schema'

    it 'sends the configured bearer and quota project only to the Google model list' do
      expect(described_class.get_models).to eq(catalog[:models])
      expect(wire.size).to eq(1)
      expect(wire.first).to include(host: 'generativelanguage.googleapis.com', path: '/v1beta/models', method: 'GET', tls: OpenSSL::SSL::VERIFY_PEER)
      expect(wire.first[:headers]).to include('authorization' => ['Bearer fixture-access'], 'x-goog-user-project' => ['fixture-project'])
      expect(wire.first[:headers]).not_to have_key('x-goog-api-key')
    end

    it 'retains the API-key-only default without starting OAuth' do
      engine[:oauth] = { enroll: false, non_interactive: true, client_id: 'fixture-id', client_secret: 'fixture-secret' }
      expect(described_class.get_models(non_interactive: true)).to eq(catalog[:models])
      expect(wire.map { |request| request[:host] }).to eq(['generativelanguage.googleapis.com'])
      expect(wire.first[:headers]).to include('x-goog-api-key' => ['fixture-key'])
      expect(wire.first[:headers]).not_to have_key('authorization')
    end

    it 'does not prompt for a missing key in noninteractive mode' do
      engine.replace({})
      expect(PWN::Auth::Prompt).not_to receive(:mask_password)
      expect { described_class.get_models(non_interactive: true) }.to raise_error(/API key/i)
      expect(wire).to be_empty
    end

    it 'refuses interactive enrollment when noninteractive even with a configured key' do
      engine[:oauth] = { enroll: true, client_id: 'fixture-id', client_secret: 'fixture-secret' }
      expect(TCPServer).not_to receive(:new)
      expect { described_class.get_models(non_interactive: true) }.to raise_error(/interactive/i)
      expect(wire).to be_empty
    end

    it 'rejects a custom base URI before any bearer, refresh or enrollment request' do
      engine[:base_uri] = 'https://example.invalid/v1beta'
      [{ bearer_token: 'fixture-access' }, { refresh_token: 'fixture-refresh' }, { enroll: true }].each do |choice|
        engine[:oauth] = choice
        expect { described_class.get_models }.to raise_error(ArgumentError, /base_uri/)
      end
      expect(wire).to be_empty
    end

    it 'rejects malformed OAuth options rather than switching credential types' do
      [{ enroll: 'true' }, { non_interactive: 'false' }, { bearer_token: "broken\nheader" }, { quota_project: [] }, { expires_at: 'soon' }, { scope: 'fixture' }, { token_uri: 'https://example.invalid' }].each do |bad|
        engine[:oauth] = bad
        expect { described_class.get_models }.to raise_error(ArgumentError, /OAuth/)
      end
      expect(wire).to be_empty
    end

    it 'does not send an expired bearer or fall back to an API key' do
      oauth[:expires_at] = Time.now.to_i - 1
      expect { described_class.get_models }.to raise_error(/expired/i)
      expect(wire).to be_empty
    end

    it 'uses the official host for an OAuth grant merged with the real configuration template' do
      engine.replace(oauth: { bearer_token: 'fixture-template-access' })
      PWN::Config::Mgmt.send(:merge_ai_defaults!, env: PWN::Config::Env)
      expect(engine[:base_uri]).to start_with('optional -')
      expect(engine[:key]).to match(/\A(?:required|optional) -/)
      expect(engine[:oauth]).to include(enroll: false, client_id: nil, client_secret: nil, quota_project: nil, refresh_token: nil, expires_at: nil)
      expect(described_class.get_models(non_interactive: true)).to eq(catalog[:models])
      expect(wire.first).to include(host: 'generativelanguage.googleapis.com', path: '/v1beta/models')
      expect(wire.first[:headers]).to include('authorization' => ['Bearer fixture-template-access'])
      expect(wire.first[:headers]).not_to have_key('x-goog-api-key')
    end

    it 'treats a template key as absent and a configured API key as usable on the default host' do
      engine.clear
      PWN::Config::Mgmt.send(:merge_ai_defaults!, env: PWN::Config::Env)
      expect(PWN::Auth::Prompt).not_to receive(:mask_password)
      expect { described_class.get_models(non_interactive: true) }.to raise_error(/API key/i)
      expect(wire).to be_empty
      engine[:key] = 'fixture-template-key'
      expect(described_class.get_models(non_interactive: true)).to eq(catalog[:models])
      expect(wire.first).to include(host: 'generativelanguage.googleapis.com', path: '/v1beta/models')
      expect(wire.first[:headers]).to include('x-goog-api-key' => ['fixture-template-key'])
    end

    it 'reuses the stored bearer on the single-model read and its list fallback when prompts are disabled' do
      oauth.merge!(non_interactive: true, enroll: true)
      expect(described_class.get_model(name: 'models/fixture')).to eq(catalog[:models].first)
      expect(wire.map { |request| request[:path] }).to eq(['/v1beta/models/fixture', '/v1beta/models'])
      expect(wire.map { |request| request[:headers]['authorization'] }).to all(eq(['Bearer fixture-access']))
      expect(wire.map { |request| request[:headers]['x-goog-api-key'] }).to all(be_nil)
    end

    it 'keeps the default single-model lookup noninteractive without switching to the key' do
      oauth.replace(enroll: true, client_id: 'fixture-desktop', client_secret: 'fixture-secret')
      expect(TCPServer).not_to receive(:open)
      expect(described_class.get_model(name: 'fixture')).to be_nil
      expect(wire).to be_empty
    end

    it 'rejects a catalog redirect without forwarding credentials or exposing response bodies' do
      read_reply.replace([302, { 'Location' => 'https://example.invalid/next' }, 'fixture-sensitive-error'])
      expect { described_class.get_models }.to raise_error(/HTTP 302/) { |err| expect(err.full_message).not_to include('fixture-sensitive-error') }
      expect(wire.map { |request| request[:host] }).to eq(['generativelanguage.googleapis.com'])
      expect(rest_log.string).to be_empty
    end

    it 'does not include a malformed catalog response in parser errors' do
      read_reply[2] = 'fixture-sensitive-response'
      expect { described_class.get_models }.to raise_error(/invalid.*model list/i) { |err| expect(err.full_message).not_to include('fixture-sensitive-response') }
    end

    it 'never consults ambient netrc credentials for the token exchange or catalog transports' do
      expect(Netrc).not_to receive(:read)
      oauth.replace(refresh_token: 'fixture-refresh', client_id: 'fixture-id', client_secret: 'fixture-secret')
      expect(described_class.get_models(non_interactive: true)).to eq(catalog[:models])
      engine[:oauth] = false
      expect(described_class.get_models(non_interactive: true)).to eq(catalog[:models])
      expect(wire.map { |request| request[:host] }).to eq(%w[oauth2.googleapis.com generativelanguage.googleapis.com generativelanguage.googleapis.com])
    end

    it 'does not deliver credential-bearing requests to global RestClient inspection hooks' do
      inspected = []
      allow(RestClient).to receive(:before_execution_procs).and_return([proc { |_request, args| inspected << args }])
      expect { described_class.get_models }.to raise_error(/Gemini/)
      expect(inspected).to be_empty
      expect(wire).to be_empty
    end

    context 'on an interactive terminal' do
      let(:oauth) { { enroll: true, client_id: 'fixture-desktop.apps.googleusercontent.com', client_secret: 'fixture-desktop-secret' } }
      let(:shown) { [] }
      let(:authorizations) { [] }
      let(:sockets) { [] }
      let(:delivery) { {} }

      before do
        allow(ENV).to receive(:[]).and_call_original
        allow(ENV).to receive(:[]).with('PWN_NONINTERACTIVE').and_return(nil)
        allow($stdin).to receive_messages(tty?: true, gets: "yes\n")
        allow($stdout).to receive(:tty?).and_return(true)
        allow($stdout).to receive(:print) { |line| shown << line }
        allow($stdout).to receive(:puts) do |line|
          shown << line
          next unless line.start_with?('https://accounts.google.com/')

          auth = URI(line)
          params = URI.decode_www_form(auth.query).to_h
          redirect = URI(params.fetch('redirect_uri'))
          expect(redirect.host).to eq('127.0.0.1')
          authorizations << [auth, params, redirect]
          sock = TCPSocket.new(redirect.host, redirect.port)
          sockets << sock
          query = { 'state' => params.fetch('state'), 'code' => 'fixture-callback-code' }.merge(delivery.fetch(:params, {}))
          target = "#{delivery.fetch(:path, '/')}?#{URI.encode_www_form(query)}#{delivery[:suffix]}"
          host = delivery.fetch(:host, "127.0.0.1:#{redirect.port}")
          sock.write("GET #{target} HTTP/1.1\r\nHost: #{host}\r\n")
          sock.write("\r\n") unless delivery[:partial]
        end
        token_reply[2] = grant.merge(refresh_token: 'fixture-issued-refresh').to_json
      end

      after { sockets.each(&:close) }

      it 'refuses enrollment if either the stored setting or the caller forbids prompts' do
        expect($stdin).not_to receive(:gets)
        expect(TCPServer).not_to receive(:open)
        [[true, false], [false, true]].each do |configured, requested|
          oauth[:non_interactive] = configured
          expect { described_class.get_models(non_interactive: requested) }.to raise_error(/enrollment requires an interactive terminal/)
          expect(described_class.get_model(name: 'fixture', non_interactive: requested)).to be_nil
        end
        expect(shown).to be_empty
        expect(wire).to be_empty
      end

      it 'does not let the caller re-enable prompts for a missing API key' do
        engine.replace(oauth: { non_interactive: true })
        expect(PWN::Auth::Prompt).not_to receive(:mask_password)
        expect { described_class.get_models(non_interactive: false) }.to raise_error(/cannot prompt for an API key/)
        expect(described_class.get_model(name: 'fixture', non_interactive: false)).to be_nil
        expect(wire).to be_empty
      end

      it 'uses an independent state and S256 verifier on an ephemeral local callback, then reuses the grant' do
        oauth[:non_interactive] = false
        token_reply[2] = grant.except(:scope).merge(refresh_token: 'fixture-issued-refresh').to_json
        expect(TCPServer).to receive(:open).with('127.0.0.1', 0).and_call_original
        2.times { expect(described_class.get_models).to eq(catalog[:models]) }
        expect(authorizations.size).to eq(1)
        url, auth, redirect = authorizations.first
        expect([url.scheme, url.host, url.path]).to eq(['https', 'accounts.google.com', '/o/oauth2/v2/auth'])
        expect(auth).to include('response_type' => 'code', 'client_id' => oauth[:client_id], 'scope' => scope, 'code_challenge_method' => 'S256', 'access_type' => 'offline', 'prompt' => 'consent')
        expect(auth.keys & %w[client_secret code_verifier access_token refresh_token]).to be_empty
        expect(redirect.to_s).to eq("http://127.0.0.1:#{redirect.port}/")
        expect(redirect.port).to be_positive
        expect(wire.map { |r| [r[:host], r[:method]] }).to eq([['oauth2.googleapis.com', 'POST'], ['generativelanguage.googleapis.com', 'GET'], ['generativelanguage.googleapis.com', 'GET']])
        form = URI.decode_www_form(wire.first[:body]).to_h
        verifier = form.fetch('code_verifier')
        expect(form).to include('grant_type' => 'authorization_code', 'code' => 'fixture-callback-code', 'redirect_uri' => redirect.to_s, 'client_secret' => oauth[:client_secret], 'client_id' => oauth[:client_id])
        expect(verifier).to match(/\A[A-Za-z0-9._~-]{43,128}\z/)
        expect(auth['code_challenge']).to eq(Base64.urlsafe_encode64(Digest::SHA256.digest(verifier), padding: false))
        expect(auth['state']).to match(/\A[A-Za-z0-9_-]{32,}\z/)
        expect([verifier, auth['code_challenge']]).not_to include(auth['state'])
        expect(oauth).to include(bearer_token: 'fixture-new-access', refresh_token: 'fixture-issued-refresh')
        reply = sockets.first.read
        expect(reply).to include('200 OK', 'Cache-Control: no-store', 'Referrer-Policy: no-referrer')
        expect(reply).not_to include(auth['state'])
        transcript = [shown.join, rest_log.string, reply].join
        [verifier, 'fixture-callback-code', 'fixture-issued-refresh', 'fixture-new-access', 'fixture-desktop-secret'].each { |secret| expect(transcript).not_to include(secret) }
      end

      it 'refuses local cancellation or a pasted code without starting the listener or using the API key' do
        expect(TCPServer).not_to receive(:open)
        ["no\n", "fixture-pasted-code\n", nil].each do |answer|
          allow($stdin).to receive(:gets).and_return(answer)
          expect { described_class.get_models }.to raise_error(/declined/i)
        end
        expect(wire).to be_empty
      end

      it 'requires the operator’s own registered client before showing a consent URL' do
        oauth.delete(:client_secret)
        expect { described_class.get_models }.to raise_error(ArgumentError, /client_id and client_secret/)
        expect(shown).to be_empty
        expect(wire).to be_empty
      end

      it 'refuses provider denial even if the callback also supplies a code' do
        delivery[:params] = { 'error' => 'access_denied', 'error_description' => 'fixture-private-description' }
        expect { described_class.get_models }.to raise_error(/denied/i) { |err| expect(err.full_message).not_to include('fixture-private-description') }
        expect(wire).to be_empty
        expect(sockets.first.read).to include('400 Bad Request')
        expect(oauth).not_to have_key(:bearer_token)
      end

      it 'rejects wrong state, host, path, malformed encoding and ambiguous callbacks without exchanging codes' do
        [{ params: { 'state' => 'mismatch' } }, { host: 'example.invalid' }, { path: '/wrong' }, { suffix: '&code=duplicate' }, { suffix: '&extra=%ZZ' }].each do |bad|
          delivery.replace(bad)
          expect { described_class.get_models }.to raise_error(/invalid.*callback/i)
          expect(sockets.last.read).to include('400 Bad Request')
        end
        states = authorizations.map { |_, params, _| params['state'] }
        expect(states.uniq).to eq(states)
        expect(wire).to be_empty
      end

      it 'bounds incomplete callback headers and closes the listener on timeout' do
        stub_const('PWN::AI::Providers::Gemini::ENROLL_TIMEOUT', 0.15)
        delivery[:partial] = true
        expect { described_class.get_models }.to raise_error(/timed out/i)
        redirect = authorizations.first.last
        expect { TCPSocket.new(redirect.host, redirect.port).close }.to raise_error(Errno::ECONNREFUSED)
        expect(wire).to be_empty
      end

      it 'does not install a first offline grant without its refresh token' do
        token_reply[2] = grant.to_json
        expect { described_class.get_models }.to raise_error(/invalid.*grant/i)
        expect(wire.map { |request| request[:host] }).to eq(['oauth2.googleapis.com'])
        expect(oauth).not_to have_key(:bearer_token)
      end

      context 'for foreground model details' do
        include_examples 'Gemini foreground detail outcomes'
      end
    end

    context 'with an expired access token and a refresh token' do
      let(:oauth) do
        { bearer_token: 'fixture-old-access', expires_at: Time.now.to_i - 60, refresh_token: 'fixture-refresh', client_id: 'fixture-id', client_secret: 'fixture-secret' }
      end

      it 'requests one scope on refresh, accepts its omission from the response, and preserves the unrotated refresh token for the next read' do
        oauth.merge!(non_interactive: true, enroll: true)
        token_reply[2] = grant.except(:scope).to_json
        before_refresh = Time.now.to_i
        2.times { expect(described_class.get_models(non_interactive: true)).to eq(catalog[:models]) }
        expected = [
          ['oauth2.googleapis.com', '/token', 'POST'],
          ['generativelanguage.googleapis.com', '/v1beta/models', 'GET'],
          ['generativelanguage.googleapis.com', '/v1beta/models', 'GET']
        ]
        expect(wire.map { |request| [request[:host], request[:path], request[:method]] }).to eq(expected)
        expect(wire.first[:tls]).to eq(OpenSSL::SSL::VERIFY_PEER)
        expect(wire.first[:headers]['content-type']).to eq(['application/x-www-form-urlencoded'])
        expect(URI.decode_www_form(wire.first[:body]).to_h).to eq('grant_type' => 'refresh_token', 'refresh_token' => 'fixture-refresh', 'client_id' => 'fixture-id', 'client_secret' => 'fixture-secret', 'scope' => scope)
        expect(wire.drop(1).map { |request| request[:headers]['authorization'] }).to all(eq(['Bearer fixture-new-access']))
        expect(engine[:oauth]).to include(non_interactive: true, bearer_token: 'fixture-new-access', refresh_token: 'fixture-refresh')
        expect(oauth[:expires_at]).to be_between(before_refresh + 3600, Time.now.to_i + 3600)
        expect(rest_log.string).to be_empty
      end

      it 'accepts a rotated refresh token without replacing client settings' do
        token_reply[2] = grant.merge(refresh_token: 'fixture-rotated').to_json
        described_class.get_models
        expect(oauth).to include(refresh_token: 'fixture-rotated', client_secret: 'fixture-secret')
      end

      it 'rejects a repeated token response field before storing or using the grant' do
        original = oauth.dup
        token_reply[2] = "#{grant.to_json.delete_suffix('}')},\"expires_in\":3600}"
        expect { described_class.get_models(non_interactive: true) }.to raise_error('Invalid Gemini OAuth grant response') { |error| expect(error.cause).to be_nil }
        expect(oauth).to eq(original)
        expect(wire.map { |r| [r[:method], r[:path]] }).to eq([%w[POST /token]])
      end

      it 'rejects incomplete, malformed or broader grants without changing the previous credentials' do
        original = oauth.dup
        bad_grants = ['not-json', 'null', '{}'] + [
          { access_token: '' }, { access_token: ['fixture-access'] }, { token_type: 'not-bearer' }, { expires_in: 0 }, { expires_in: 'soon' }, { refresh_token: nil },
          { error: 'invalid_grant' }, { scope: nil }, { scope: '' }, { scope: [] }, { scope: 'fixture-other' }, { scope: "#{scope} https://www.googleapis.com/auth/cloud-platform" }
        ].map { |bad| grant.merge(bad).to_json }
        bad_grants.each do |body|
          token_reply[2] = body
          expect { described_class.get_models }.to raise_error(/invalid.*grant/i)
          expect(oauth).to eq(original)
        end
        expect(wire.map { |request| request[:host] }).to eq(Array.new(bad_grants.length, 'oauth2.googleapis.com'))
        expect(rest_log.string).to be_empty
      end

      it 'does not follow token redirects, expose provider response bodies, or use the API key after failure' do
        token_reply.replace([303, { 'Location' => 'https://example.invalid/next' }, 'fixture-sensitive-error'])
        original = oauth.dup
        expect { described_class.get_models }.to raise_error(/HTTP 303/) { |err| expect(err.full_message).not_to include('fixture-sensitive-error') }
        expect(wire.map { |request| request[:host] }).to eq(['oauth2.googleapis.com'])
        expect(oauth).to eq(original)
        expect(rest_log.string).to be_empty
      end
    end
  end
end

describe PWN::AI::Providers::Gemini, 'API key preflight' do
  let(:engine) { { oauth: { non_interactive: true, bearer_token: 'fixture-unused' } } }

  before do
    stub_const('PWN::Config::Env', { ai: { providers: { gemini: engine } } })
    allow($stdin).to receive(:tty?).and_return(true)
    allow($stdout).to receive(:tty?).and_return(true)
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
    expect(PWN::HTTP::TransparentBrowser).not_to receive(:open)
    expect(Net::HTTP).not_to receive(:new)
    expect(TCPServer).not_to receive(:open)
  end

  it 'refuses an absent or template key when the saved policy forbids prompts' do
    [nil, 'optional - configure a key'].each do |key|
      engine[:key] = key
      # No route or model operation: only the key-only transport preflight is exercised.
      expect { described_class.send(:gemini_rest_call) }.to raise_error('Set ai.gemini.key; cannot prompt for an API key noninteractively')
    end
  end

  it 'also refuses the missing key for a noninteractive call or process' do
    engine[:oauth] = false
    expect { described_class.send(:gemini_rest_call, non_interactive: true) }.to raise_error(/cannot prompt for an API key/)
    allow(ENV).to receive(:[]).and_call_original
    allow(ENV).to receive(:[]).with('PWN_NONINTERACTIVE').and_return('1')
    expect { described_class.send(:gemini_rest_call) }.to raise_error(/cannot prompt for an API key/)
  end
end

describe PWN::AI::Providers::Gemini do
  it 'should display information for authors' do
    authors_response = PWN::AI::Providers::Gemini
    expect(authors_response).to respond_to :authors
  end

  it 'should display information for existing help method' do
    help_response = PWN::AI::Providers::Gemini
    expect(help_response).to respond_to :help
  end

  it 'does not expose get_plan_usage' do
    expect(described_class).not_to respond_to(:get_plan_usage)
  end

  it 'chat_with_tools honors PromptCache when prompt_cache is on' do
    src = File.read(described_class.method(:chat_with_tools).source_location.first)
    expect(src).to include('PromptCache.gemini_system_instruction')
    expect(src).to include('enabled?(engine: :gemini)')
  end

  it 'separates Gemini thought parts from visible content' do
    out = described_class.send(
      :gemini_resp_to_oa,
      response: {
        candidates: [{
          content: {
            parts: [
              { thought: true, text: 'I should call shell.' },
              { text: 'Calling tools.' },
              { functionCall: { name: 'shell', args: { command: 'id' } } }
            ]
          }
        }]
      }
    )
    expect(out[:assistant_message][:thinking]).to eq('I should call shell.')
    expect(out[:assistant_message][:content]).to eq('Calling tools.')
  end
end
