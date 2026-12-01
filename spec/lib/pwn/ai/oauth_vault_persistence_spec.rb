# frozen_string_literal: true

require 'spec_helper'
require 'net/http'
require 'stringio'
require 'tmpdir'

RSpec.shared_context 'operator OAuth vault fixture' do
  before do
    @home = Dir.mktmpdir('pwn-oauth-vault-')
    allow(Dir).to receive(:home).and_return(@home)
    @path = File.join(@home, 'custom-vault')
    @decryptor = File.join(@home, 'independent-decryptor')
    stub_const('PWN::Config::Env', { driver_opts: { pwn_env_path: @path, pwn_dec_path: @decryptor }, ai: { providers: {} }, cloud: { gcp: {} } })
    @runtime = Thread.current[:pwn_request_runtime]
    Thread.current[:pwn_request_runtime] = nil
    @cfg = { unrelated: 'keep', ai: { providers: {} }, cloud: { gcp: {} } }
    @key = Base64.strict_encode64('k' * 32)
    @iv = Base64.strict_encode64('i' * 16)
    allow(ENV).to receive(:fetch).and_call_original
    allow(ENV).to receive(:fetch).with('PWN_DECRYPTOR_KEY', nil).and_return(nil)
    allow(ENV).to receive(:fetch).with('PWN_DECRYPTOR_IV', nil).and_return(nil)
    @selector = { yubikey: { slot: 2, serial: '123456' } }
    @device = double('offline YubiKey')
    stub_const('PWN::Auth::YubiKey', @device)
    allow(@device).to receive(:challenge_response) do |opts|
      expect(opts).to include(@selector[:yubikey])
      OpenSSL::HMAC.digest('SHA1', 'synthetic-slot-secret', opts.fetch(:challenge))
    end
    File.write(@path, YAML.dump(@cfg))
    PWN::Vault.encrypt(file: @path, key: @key, iv: @iv)
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
  end

  after do
    Thread.current[:pwn_request_runtime] = @runtime
    FileUtils.remove_entry(@home)
  end

  def request_runtime(engine, oauth)
    runtime = instance_double(PWN::AI::Agent::RequestRuntime)
    # The real runtime returns a copy and replaces (rather than merges) its OAuth mapping.
    allow(runtime).to receive(:provider_config).with(engine) { { oauth: oauth.dup } }
    allow(runtime).to receive(:update_provider_oauth).with(engine, kind_of(Hash)) do |_engine, updated|
      oauth = updated.dup
      :updated
    end
    runtime
  end

  def expect_ciphertext_only_staging(access:, expected:, secrets:)
    before = File.binread(@path)
    expect(PWN::Vault).not_to receive(:decrypt)
    expect(PWN::Vault).not_to receive(:encrypt)
    expect(File).not_to receive(:write)
    expect(Tempfile).to receive(:create).and_wrap_original do |create, *args, &block|
      create.call(*args) do |temp|
        expect(temp).to receive(:write).and_wrap_original do |write, bytes|
          plaintext = PWN::Vault.decrypt_data(access.merge(data: bytes))
          expect(YAML.safe_load(plaintext, permitted_classes: [Symbol], symbolize_names: true)).to eq(expected)
          expect(bytes).not_to include(*secrets)
          expect(File.binread(@path)).to eq(before)
          expect(temp.stat.mode & 0o777).to eq(0o600)
          write.call(bytes)
        end
        block.call(temp)
      end
    end
  end

  def expect_refresh_exchange(endpoint, fields)
    expect(RestClient::Request).to receive(:execute).with(hash_including(method: :post, url: endpoint)) do |request, &handler|
      payload = request.fetch(:payload)
      payload = JSON.parse(payload, symbolize_names: true) if payload.is_a?(String)
      expect(payload).to eq(fields.merge(grant_type: 'refresh_token'))
      response = instance_double(RestClient::Response, code: 200, body: JSON.generate(access_token: 'rotated-access', refresh_token: 'rotated-refresh', expires_in: 3600))
      handler ? handler.call(response) : response
    end
  end

  def renew_in_hardware_vault(config_path, options, saved_settings: {}, grant_fields: {})
    @cfg.dig(*config_path, :oauth)[:scope] = 'vault-only-scope'
    File.write(@path, YAML.dump(@cfg))
    PWN::Vault.encrypt({ file: @path }.merge(@selector))
    expect(PWN::Vault).not_to receive(:decrypt)
    expect(PWN::Vault).not_to receive(:encrypt)

    started = Time.now.to_i
    expect(described_class.refresh_oauth_bearer_token(options)).to eq('rotated-access')
    persisted = PWN::Vault.dump(file: @path)
    expires_at = persisted.dig(*config_path, :oauth, :expires_at)
    expect(expires_at).to be_between(started + 3600, Time.now.to_i + 3600)
    issued = grant_fields.merge(bearer_token: 'rotated-access', refresh_token: 'rotated-refresh', expires_at: expires_at)
    @cfg.dig(*config_path, :oauth).merge!(saved_settings, issued)
    expect(persisted).to eq(@cfg)
    expect(File.binread(@path)).to start_with(PWN::Vault::YUBIKEY_HEADER)
    expect(File.stat(@path).mode & 0o777).to eq(0o600)
    expect(Dir.children(@home)).to eq(['custom-vault'])
    issued
  end
end

RSpec.describe 'OAuth vault persistence' do
  include_context 'operator OAuth vault fixture'

  {
    PWN::AI::Providers::OpenAI => %i[ai providers openai],
    PWN::AI::Providers::Grok => %i[ai providers grok],
    PWN::Cloud::GCP::GoogleWorkspace => %i[cloud gcp googleworkspace]
  }.each do |provider, config_path|
    describe provider do
      let(:registration) do
        route = { token_uri: 'https://registered.invalid/token', client_id: 'registered-client' }
        case config_path.last
        when :openai then route.merge(issuer: 'https://auth.openai.com')
        when :grok then route
        else {}
        end
      end

      let(:grant_metadata) { registration.empty? ? {} : { grant_registration: registration } }

      def persist_fixture_grant(oauth)
        options = { oauth: oauth }
        options[:registration] = registration unless registration.empty?
        described_class.send(:persist_oauth_to_vault, **options)
      end

      before do
        @cfg.dig(*config_path[0...-1])[config_path.last] = { model: 'fixture-model', oauth: registration.merge(refresh_token: 'previous-refresh') }
      end

      it 'merges OAuth fields through the shared updater without requiring a sidecar' do
        oauth = { bearer_token: 'rotated-access', refresh_token: 'rotated-refresh', expires_at: 123, ignored: 'do-not-persist' }
        expect(PWN::Vault).not_to receive(:decrypt)
        expect(PWN::Vault).not_to receive(:encrypt)
        expect(PWN::Vault).to receive(:update).with(file: @path, decryptor_file: @decryptor).and_yield(@cfg).and_return(:saved)

        expect(persist_fixture_grant(oauth)).to be(true)
        expect(@cfg.dig(*config_path, :oauth)).to eq(registration.merge(oauth.except(:ignored), grant_metadata))
        expect(@cfg.dig(*config_path, :model)).to eq('fixture-model')
        expect(@cfg[:unrelated]).to eq('keep')
        expect(File).not_to exist(@decryptor)
      end

      %i[legacy hardware].each do |format|
        it "preserves #{format} credentials and field merge semantics with ciphertext-only staging" do
          access = format == :hardware ? @selector : { key: @key, iv: @iv }
          File.write(@decryptor, YAML.dump(key: @key, iv: @iv)) if format == :legacy
          @cfg.dig(*config_path, :oauth).merge!(expires_at: 42, keep: 'unchanged')
          File.write(@path, YAML.dump(@cfg))
          PWN::Vault.encrypt({ file: @path }.merge(access))
          sidecar_before = File.binread(@decryptor) if format == :legacy
          oauth = { bearer_token: 'rotated-access', refresh_token: nil, expires_at: nil,
                    id_token: 'rotated-id', account_id: 'rotated-account', client_id: 'fixture-client-id',
                    client_secret: 'fixture-client-secret', redirect_uri: 'https://example.invalid/callback', scope: 'fixture-scope', ignored: 'ignored' }
          accepted = %i[bearer_token]
          accepted += %i[id_token account_id] if config_path.last == :openai
          accepted += %i[client_id client_secret redirect_uri scope] if config_path.last == :googleworkspace
          expected = Marshal.load(Marshal.dump(@cfg))
          expected.dig(*config_path, :oauth).merge!(oauth.slice(*accepted), grant_metadata)
          expect_ciphertext_only_staging(access: access, expected: expected, secrets: %w[rotated-access fixture-client-secret])

          expect(persist_fixture_grant(oauth)).to be(true)
          expect(PWN::Vault.dump({ file: @path }.merge(access))).to eq(expected)
          expect(File.stat(@path).mode & 0o777).to eq(0o600)
          if format == :legacy
            expect(File.binread(@decryptor)).to eq(sidecar_before)
            expect(Dir.children(@home)).to match_array(%w[custom-vault independent-decryptor])
          else
            expect(File.binread(@path)).to start_with(PWN::Vault::YUBIKEY_HEADER)
            expect(Dir.children(@home)).to eq(['custom-vault'])
          end
        end
      end

      it 'fails closed without prompting when legacy credentials are missing' do
        before = File.binread(@path)
        expect(PWN::Vault).not_to receive(:decrypt_data)
        expect(PWN::Vault).not_to receive(:encrypt_data)
        expect(persist_fixture_grant(bearer_token: 'rotated-access')).to be(false)
        expect(File.binread(@path)).to eq(before)
        expect(Dir.children(@home)).to eq(['custom-vault'])
      end

      it 'keeps ciphertext unchanged and excludes secret-bearing exception text on encryption failure' do
        File.write(@decryptor, YAML.dump(key: @key, iv: @iv))
        before = File.binread(@path)
        allow(PWN::Vault).to receive(:encrypt_data).and_raise(IOError, 'synthetic-private-error')
        expect(PWN::Vault).not_to receive(:decrypt)
        expect(File).not_to receive(:write)
        expect(Tempfile).not_to receive(:create)
        result = nil

        expect do
          result = persist_fixture_grant(bearer_token: 'rotated-access')
        end.to output(/\A\[!\] .* OAuth vault persistence failed \(session tokens still updated\): IOError\n\z/).to_stderr
        expect(result).to be(false)
        expect(File.binread(@path)).to eq(before)
        expect(Dir.children(@home)).to match_array(%w[custom-vault independent-decryptor])
      end

      it 'uses the default vault path with hardware metadata and no sidecar' do
        default_path = File.join(@home, '.pwn', 'pwn.yaml')
        FileUtils.mkdir_p(File.dirname(default_path))
        File.write(default_path, YAML.dump(@cfg))
        PWN::Vault.encrypt({ file: default_path }.merge(@selector))
        custom_before = File.binread(@path)
        PWN::Config::Env[:driver_opts] = {}

        expect(persist_fixture_grant(bearer_token: 'rotated-access')).to be(true)
        expect(PWN::Vault.dump(file: default_path).dig(*config_path, :oauth, :bearer_token)).to eq('rotated-access')
        expect(File.binread(@path)).to eq(custom_before)
        expect(Dir.children(File.dirname(default_path))).to eq(['pwn.yaml'])
      end

      it 'leaves hardware ciphertext unchanged when the device disappears after decryption' do
        File.write(@path, YAML.dump(@cfg))
        PWN::Vault.encrypt({ file: @path }.merge(@selector))
        before = File.binread(@path)
        calls = 0
        allow(@device).to receive(:challenge_response) do |opts|
          calls += 1
          raise IOError, 'synthetic-private-error' if calls > 1

          OpenSSL::HMAC.digest('SHA1', 'synthetic-slot-secret', opts.fetch(:challenge))
        end
        expect(PWN::Vault).not_to receive(:decrypt)
        expect(File).not_to receive(:write)
        expect(Tempfile).not_to receive(:create)
        result = nil

        expect do
          result = persist_fixture_grant(bearer_token: 'rotated-access')
        end.to output(/\A\[!\] .* OAuth vault persistence failed \(session tokens still updated\): IOError\n\z/).to_stderr
        expect(result).to be(false)
        expect(calls).to eq(2)
        expect(File.binread(@path)).to eq(before)
        expect(Dir.children(@home)).to eq(['custom-vault'])
      end

      if config_path.first == :ai
        it 'refuses to persist a grant with a missing or incomplete issuing registration before opening the vault' do
          expect(PWN::Vault).not_to receive(:update)
          [{}, { registration: {} }, { registration: registration.except(:token_uri) }].each do |binding|
            expect(described_class.send(:persist_oauth_to_vault, oauth: { bearer_token: 'rotated-access' }, **binding)).to be(false)
          end
        end

        it 'renews into the hardware vault without replacing request-local settings or the noninteractive guard' do
          engine = config_path.last
          settings = { token_uri: 'https://request.invalid/token', client_id: 'request-client', non_interactive: true }
          route = settings.slice(:token_uri, :client_id)
          @cfg.dig(*config_path, :oauth).merge!(route)
          runtime = request_runtime(engine, settings.merge(refresh_token: 'previous-refresh'))
          Thread.current[:pwn_request_runtime] = runtime
          PWN::Config::Env[:ai][:providers][engine] = { oauth: { refresh_token: 'global-refresh' } }
          options = { refresh_token: 'previous-refresh', non_interactive: false }
          expect_refresh_exchange(settings[:token_uri], { refresh_token: 'previous-refresh', client_id: 'request-client' })

          issued = renew_in_hardware_vault(config_path, options, grant_fields: { grant_registration: registration.merge(route) })
          expect(runtime.provider_config(engine)[:oauth]).to eq(settings.merge(issued))
          caller_grant = engine == :grok ? route.merge(issued) : issued
          expect(options).to eq(caller_grant.merge(non_interactive: false))
          expect(PWN::Config::Env.dig(:ai, :providers, engine, :oauth)).to eq(refresh_token: 'global-refresh')

          # A fresh reader must still pair the rotated token with the same registration.
          Thread.current[:pwn_request_runtime] = nil
          PWN::Config::Env[:ai][:providers][engine] = PWN::Vault.dump(file: @path).dig(*config_path)
          saved = PWN::Config::Env.dig(:ai, :providers, engine, :oauth)
          expect(saved).to include(settings.slice(:token_uri, :client_id))
          expect_refresh_exchange(settings[:token_uri], { refresh_token: 'rotated-refresh', client_id: 'request-client' })
          expect(described_class.refresh_oauth_bearer_token(refresh_token: saved.fetch(:refresh_token))).to eq('rotated-access')
        end

        {
          'client ID' => { client_id: 'independent-client' },
          'token origin' => { token_uri: 'https://independent.invalid/token' },
          'token path' => { token_uri: 'https://request.invalid/other-token' }
        }.each do |difference, alternate|
          it "does not replace a vault grant whose #{difference} differs from the active registration" do
            engine = config_path.last
            registered = { client_id: 'request-client', token_uri: 'https://request.invalid/token', refresh_token: 'previous-refresh' }
            @cfg[:ai][:providers][engine] = { oauth: registered.merge(alternate) }
            File.binwrite(@path, PWN::Vault.encrypt_data(@selector.merge(data: YAML.dump(@cfg))))
            before = File.binread(@path)
            runtime = request_runtime(engine, registered.dup)
            Thread.current[:pwn_request_runtime] = runtime
            expect_refresh_exchange(registered[:token_uri], { refresh_token: 'previous-refresh', client_id: 'request-client' })

            expect(described_class.refresh_oauth_bearer_token(refresh_token: 'previous-refresh')).to eq('rotated-access')
            expect(runtime.provider_config(engine)[:oauth]).to include(registered.merge(refresh_token: 'rotated-refresh'))
            expect(File.binread(@path) == before).to be(true), 'an unrelated encrypted vault was rewritten'
            expect(PWN::Vault.dump(file: @path)).to eq(@cfg)
          end
        end
      else
        it 'persists the Google Workspace rotation independently of the active AI request' do
          runtime = request_runtime(:openai, { non_interactive: true })
          Thread.current[:pwn_request_runtime] = runtime
          client = { client_id: 'fixture-id', client_secret: 'fixture-secret' }
          options = client.merge(refresh_token: 'previous-refresh')
          expect_refresh_exchange('https://oauth2.googleapis.com/token', options)

          issued = renew_in_hardware_vault(config_path, options, saved_settings: client)
          expect(PWN::Config::Env.dig(*config_path, :oauth)).to eq(client.merge(issued))
          expect(runtime.provider_config(:openai)[:oauth]).to eq(non_interactive: true)
        end
      end
    end
  end

  describe PWN::AI::ProviderAuth do
    it 'reuses one Gemini catalog renewal after returning to the console that owned the same grant' do
      prior = { client_id: 'fixture-desktop', client_secret: 'fixture-client-secret', refresh_token: 'fixture-before', expires_at: 1 }
      @cfg[:ai][:providers][:gemini] = { oauth: prior.dup }
      File.binwrite(@path, PWN::Vault.encrypt_data(@selector.merge(data: YAML.dump(@cfg))))
      PWN::Config::Env[:ai][:providers][:gemini] = { oauth: prior.merge(enroll: false) }
      Thread.current[:pwn_request_runtime] = request_runtime(:gemini, prior.merge(non_interactive: true))
      requests = []
      allow_any_instance_of(Net::HTTP).to receive(:connect)
      allow_any_instance_of(Net::HTTP).to receive(:request) do |http, req, *, &block|
        requests << [http.address, req.method, req.path]
        if req.method == 'POST'
          expect(URI.decode_www_form(req.body_stream&.read || req.body).to_h.fetch('refresh_token')).to eq('fixture-before')
          body = JSON.generate(token_type: 'Bearer', access_token: 'fixture-renewed', refresh_token: 'fixture-after', expires_in: 3600)
        else
          expect(req['Authorization']).to eq('Bearer fixture-renewed')
          body = JSON.generate(models: [{ name: 'models/fixture' }])
        end
        io = Net::BufferedIO.new(StringIO.new("HTTP/1.1 200 OK\r\nContent-Length: #{body.bytesize}\r\n\r\n#{body}"))
        Net::HTTPResponse.read_new(io).tap { |response| response.reading_body(io, true) { block&.call(response) } }
      end

      expect(PWN::AI::Providers::Gemini.get_models(non_interactive: true)).to contain_exactly(name: 'models/fixture')
      Thread.current[:pwn_request_runtime] = nil
      expect(PWN::AI::Providers::Gemini.get_models(non_interactive: true)).to contain_exactly(name: 'models/fixture')
      list = ['generativelanguage.googleapis.com', 'GET', '/v1beta/models']
      expect(requests).to eq([['oauth2.googleapis.com', 'POST', '/token'], list, list])
      saved = PWN::Vault.dump(file: @path).dig(:ai, :providers, :gemini, :oauth)
      expect(saved).to include(client_id: 'fixture-desktop', refresh_token: 'fixture-after')
      expect(PWN::Config::Env.dig(:ai, :providers, :gemini, :oauth)).to eq(saved.merge(enroll: false))
    end

    it 'keeps unrelated, replaced, and previously unconfigured console grants out of scoped Gemini rotation' do
      prior = { client_id: 'fixture-client', client_secret: 'fixture-secret', refresh_token: 'fixture-prior', quota_project: 'fixture-project' }
      issued = { bearer_token: 'fixture-issued', refresh_token: 'fixture-rotation', expires_at: 123 }
      allow(PWN::Vault).to receive(:update).and_yield(@cfg)
      controls = [prior.merge(client_id: 'other'), prior.merge(client_secret: 'other'), prior.merge(quota_project: 'other'),
                  prior.merge(refresh_token: 'different'), prior.merge(bearer_token: 'already-renewed'), {}, false]
      controls.each do |unscoped|
        PWN::Config::Env[:ai][:providers][:gemini] = { oauth: unscoped.dup }
        Thread.current[:pwn_request_runtime] = request_runtime(:gemini, prior.dup)
        described_class.store(engine: :gemini, oauth: prior.dup, tokens: issued)
        expect(PWN::Config::Env.dig(:ai, :providers, :gemini, :oauth)).to eq(unscoped)
      end
      PWN::Config::Env[:ai][:providers][:gemini] = { oauth: prior.dup }
      Thread.current[:pwn_request_runtime] = request_runtime(:gemini, prior.dup)
      described_class.store(engine: :gemini, oauth: prior.except(:refresh_token), tokens: issued)
      expect(PWN::Config::Env.dig(:ai, :providers, :gemini, :oauth)).to eq(prior) # new consent, not a renewal of the console's grant
    end

    it 'stages only renewed Gemini grant fields from the shared store in the hardware vault' do
      registration = { client_id: 'fixture-desktop', client_secret: 'fixture-secret', refresh_token: 'previous-refresh' }
      @cfg[:ai][:providers][:gemini] = { model: 'vault-model', oauth: registration.dup }
      File.binwrite(@path, PWN::Vault.encrypt_data(@selector.merge(data: YAML.dump(@cfg))))
      settings = registration.merge(non_interactive: true)
      runtime = request_runtime(:gemini, settings.dup)
      Thread.current[:pwn_request_runtime] = runtime
      caller_oauth = registration.dup
      issued = { bearer_token: 'rotated-access', refresh_token: 'rotated-refresh', expires_at: Time.now.to_i + 3600 }
      @cfg.dig(:ai, :providers, :gemini, :oauth).merge!(issued)
      expect_ciphertext_only_staging(access: @selector, expected: @cfg, secrets: %w[rotated-access rotated-refresh fixture-verifier])

      expect(described_class.store(engine: :gemini, oauth: caller_oauth, tokens: issued.merge(code_verifier: 'fixture-verifier', non_interactive: false))).to be(true)
      expect(caller_oauth).to eq(registration.merge(issued))
      expect(runtime.provider_config(:gemini)[:oauth]).to eq(settings.merge(issued))
      expect(PWN::Config::Env[:ai][:providers]).to be_empty
      expect(PWN::Vault.dump(file: @path)).to eq(@cfg)
      expect(File.binread(@path)).to start_with(PWN::Vault::YUBIKEY_HEADER)
      expect(File.stat(@path).mode & 0o777).to eq(0o600)
      expect(Dir.children(@home)).to eq(['custom-vault'])
    end

    it 'never publishes a Gemini grant to a different desktop registration, project, or prior grant' do
      registered = { client_id: 'fixture-desktop', client_secret: 'fixture-secret', quota_project: 'project-a', refresh_token: 'prior' }
      issued = { bearer_token: 'fixture-access', refresh_token: 'fixture-rotation', expires_at: 123 }
      [{ client_id: 'other-desktop' }, { client_secret: 'other-secret' }, { quota_project: 'project-b' }, { refresh_token: 'other-grant' }].each do |difference|
        other = registered.merge(difference)
        @cfg[:ai][:providers][:gemini] = { oauth: other.dup }
        File.binwrite(@path, PWN::Vault.encrypt_data(@selector.merge(data: YAML.dump(@cfg))))
        before = File.binread(@path)
        runtime = request_runtime(:gemini, other.dup)
        Thread.current[:pwn_request_runtime] = runtime
        PWN::Config::Env[:ai][:providers][:gemini] = { oauth: other.dup }
        caller_oauth = registered.dup

        expect(described_class.store(engine: :gemini, oauth: caller_oauth, tokens: issued)).to be(false)
        expect(caller_oauth).to eq(registered.merge(issued))
        expect(runtime.provider_config(:gemini)[:oauth]).to eq(other)
        expect(PWN::Config::Env.dig(:ai, :providers, :gemini, :oauth)).to eq(other)
        expect(File.binread(@path) == before).to be(true), 'an unrelated encrypted vault was rewritten'
      end
    end
  end
end
