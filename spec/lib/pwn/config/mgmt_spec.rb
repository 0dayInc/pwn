# frozen_string_literal: true

require 'spec_helper'
require 'net/http'

describe PWN::Config::Mgmt do
  it 'should display information for authors' do
    authors_response = PWN::Config::Mgmt
    expect(authors_response).to respond_to :authors
  end

  it 'should display information for existing help method' do
    help_response = PWN::Config::Mgmt
    expect(help_response).to respond_to :help
  end

  it 'defaults root ai_profiles without overwriting configured profiles' do
    expect(described_class.env_template.dig(:ai, :agent, :profiles)).to eq({})
    env = { ai: { active: 'ollama' } }
    described_class.send(:merge_ai_defaults!, env: env)
    expect(env.dig(:ai, :agent, :profiles)).to eq({})
    env.dig(:ai, :agent, :profiles)[:local] = { model: 'fixture' }
    described_class.send(:merge_ai_defaults!, env: env)
    expect(env.dig(:ai, :agent, :profiles)[:local]).to eq(model: 'fixture')
  end

  it 'defaults every TUI role to the configured palette' do
    expect(described_class.env_template.dig(:runtime, :repl, :aiconsole, :theme)).to eq(
      border: 'black', title: 'red', operator: 'red', request: 'white',
      assistant: 'white', task: 'green', tool: 'cyan', result: 'yellow',
      notice: 'cyan', warning: 'red', category: 'yellow', value: 'white',
      composer: 'white', header: 'white', footer: 'white', prompt: 'red',
      selection: 'red', status: 'yellow'
    )
  end

  describe '.env_template AI providers' do
    let(:ai) { described_class.env_template[:ai] }

    it 'includes ollama and openwebui provider slots' do
      expect(ai[:providers]).to include(:ollama, :openwebui)
      expect(ai[:providers][:ollama]).to be_a(Hash)
      expect(ai[:providers][:openwebui]).to be_a(Hash)
    end

    it 'marks ollama key optional (stock ollama needs none)' do
      key = ai[:providers][:ollama][:key].to_s
      expect(key).to match(/\Aoptional\b/i)
      expect(ai[:providers][:ollama][:base_uri].to_s).to match(/11434|optional/i)
      expect(ai[:providers][:ollama][:model]).not_to be_nil
    end

    it 'requires openwebui base_uri, key, and model' do
      expect(ai[:providers][:openwebui][:base_uri].to_s).to match(/\Arequired\b/i)
      expect(ai[:providers][:openwebui][:key].to_s).to match(/\Arequired\b/i)
      expect(ai[:providers][:openwebui][:model].to_s).to match(/\Arequired\b/i)
    end

    it 'describes only supported OAuth settings and never opts a fresh vault into enrollment' do
      expect(ai[:providers][:gemini][:oauth]).to include(enroll: false, client_id: nil, client_secret: nil, quota_project: nil)
      expect(ai[:providers][:openwebui][:oauth]).to include(enroll: false, provider: nil)
      expect(ai[:providers][:anthropic][:oauth]).to eq(platform_access_token: nil)
      %i[openai grok].each { |engine| expect(ai[:providers][engine].dig(:oauth, :enroll)).to be(false) }
    end
  end

  describe '.merge_ai_defaults! (private)' do
    it 'backfills missing :ollama and :openwebui hashes when active points at them' do
      env = { ai: { active: 'ollama', agent: {} } }
      described_class.send(:merge_ai_defaults!, env: env)
      expect(env[:ai][:providers][:ollama]).to be_a(Hash)
      expect(env[:ai][:providers][:ollama]).to include(:base_uri, :model, :key)
      expect(env[:ai][:providers][:openwebui]).to be_a(Hash)
      expect(env[:ai][:providers][:openwebui]).to include(:base_uri, :key, :model)
    end

    it 'does not overwrite operator-provided engine values' do
      env = {
        ai: {
          active: 'openwebui',
          openwebui: { base_uri: 'https://owu.example', key: 'sk-test', model: 'm1' }
        }
      }
      described_class.send(:merge_ai_defaults!, env: env)
      expect(env[:ai][:providers][:openwebui][:base_uri]).to eq 'https://owu.example'
      expect(env[:ai][:providers][:openwebui][:key]).to eq 'sk-test'
      expect(env[:ai][:providers][:openwebui][:model]).to eq 'm1'
      expect(env[:ai][:providers][:openwebui][:num_ctx]).not_to be_nil
    end
  end

  describe '.relocate_env!' do
    it 'moves a legacy engine hash into the template namespace and keeps the operator value' do
      template = {
        ai: {
          active: 'grok',
          providers: {
            grok: { key: 'stock', model: 'stock-model' }
          }
        }
      }
      document = {
        ai: {
          active: 'grok',
          grok: { key: 'operator-key' }
        }
      }

      described_class.relocate_env!(document: document, template: template)

      expect(document[:ai]).not_to have_key(:grok)
      expect(document[:ai][:providers][:grok][:key]).to eq('operator-key')
      expect(document[:ai][:providers][:grok][:model]).to eq('stock-model')
      expect(document[:ai][:active]).to eq('grok')
    end

    it 'moves deprecated plugin and ai keys onto module paths and drops keys with no module' do
      document = {
        ai: {
          openclaw: { key: 'drop-me' },
          learning: { max_baks: 9 },
          reward: { verifier_precedence: false },
          engagement: { enforce: 'warn' }
        },
        plugins: {
          hunter: { api_key: 'hunter-live' },
          meshtastic: { transport: 'serial' }
        },
        memory: { enabled: false }
      }

      described_class.relocate_env!(document: document)

      expect(document[:ai]).not_to have_key(:openclaw)
      expect(document).not_to have_key(:plugins)
      expect(document.dig(:ai, :agent, :learning, :max_baks)).to eq(9)
      expect(document.dig(:ai, :agent, :learning, :reward, :verifier_precedence)).to eq(false)
      expect(document.dig(:engagement, :enforce)).to eq('warn')
      expect(document.dig(:recon, :hunter, :api_key)).to eq('hunter-live')
      expect(document.dig(:runtime, :repl, :mesh, :transport)).to eq('serial')
      expect(document.dig(:ai, :memory, :enabled)).to eq(false)
    end

    it 'is idempotent once the document already matches the template' do
      template = PWN::Config::Mgmt.env_template
      document = { ai: { active: 'ollama', providers: { ollama: { model: 'kept' } } } }
      before = Marshal.dump(document)

      described_class.relocate_env!(document: document, template: template)

      expect(Marshal.dump(document)).to eq(before)
    end
  end

  describe 'meshtastic transports' do
    let(:mesh) { described_class.env_template.dig(:runtime, :repl, :mesh) }

    it 'defaults transport to auto and includes serial bluetooth tcp mqtt' do
      expect(mesh[:transport].to_s).to eq('auto')
      expect(mesh[:serial]).to include(:port, :baud, :bits, :stop, :parity)
      expect(mesh[:bluetooth]).to include(:address)
      expect(mesh[:tcp]).to include(:host, :port)
      expect(mesh[:mqtt]).to include(:host, :port, :tls, :user, :pass)
      expect(mesh[:dispatch_to_pwn_ai]).to eq(false)
      expect(mesh[:ai_whitelist]).to eq([])
    end
  end

  describe '.refresh_env provider authentication' do
    around do |example|
      Dir.mktmpdir do |root|
        @tmp = root
        example.run
      end
    end

    before do
      @path = File.join(@tmp, 'fixture.yaml')
      allow(Dir).to receive(:home).and_return(@tmp)
      @env_prior = PWN::Config::Env.to_h
      @redacted_prior = PWN::Config::Env::Redacted if PWN::Config::Env.const_defined?(:Redacted, false)
      PWN::Config::Env.install(store: {})
      PWN::Config::Env.install_redacted(redacted: {})
      allow(described_class).to receive(:install_default_skills)
      allow(described_class).to receive(:load_skills)
      allow(PWN::AI::Memory).to receive(:load)
      allow(PWN::AI::Cron).to receive(:install_defaults)
      allow(PWN::Config::Migrate).to receive(:needed?).and_return(false)
      allow(ENV).to receive(:[]).and_call_original
      allow(ENV).to receive(:[]).with('PWN_NONINTERACTIVE').and_return(nil)
      allow($stdin).to receive(:tty?).and_return(true)
      allow($stdout).to receive(:tty?).and_return(true)
      described_class.default_env(pwn_env_path: @path, pwn_dec_path: "#{@path}.decryptor")
    end

    after do
      PWN::Config::Env.install(store: @env_prior) if @env_prior
      PWN::Config::Env.install_redacted(redacted: @redacted_prior) if @redacted_prior
    end

    def load_provider(engine, config)
      PWN::Vault.update(file: @path) { |env| env[:ai] = { active: engine, engine => config } }
      described_class.refresh_env(pwn_env_path: @path)
    end

    it 'loads OAuth without a key prompt, preserving boolean opt-in for any selected engine' do
      expect(PWN::Auth::Prompt).not_to receive(:mask_password)
      %i[openai grok gemini openwebui].each do |engine|
        load_provider(engine, oauth: true)
        expect(PWN::Config::Env.dig(:ai, :providers, engine, :oauth, :enroll)).to be(true)
      end
      load_provider(:anthropic, oauth: { platform_access_token: 'fixture-platform' })
      expect(PWN::Config::Env.dig(:ai, :providers, :anthropic, :oauth, :platform_access_token)).to eq('fixture-platform')
      expect(PWN::Config::Env::Redacted.to_s).not_to include('fixture-platform')
      load_provider(:ollama, oauth: false)
    end

    it 'prompts for a gateway key on a terminal only when no grant was selected' do
      ['optional - key', 'required - key', 'REDACTED'].each do |placeholder|
        expect(PWN::Auth::Prompt).to receive(:mask_password).once.and_return('fixture-key')
        load_provider(:openwebui, key: placeholder)
        expect(PWN::Config::Env.dig(:ai, :providers, :openwebui, :key)).to eq('fixture-key')
      end
      allow(ENV).to receive(:[]).with('PWN_NONINTERACTIVE').and_return('1')
      expect(PWN::Auth::Prompt).not_to receive(:mask_password)
      load_provider(:openwebui, key: nil)
    end

    it 'does not accept a namespace helper as an engine' do
      allow(ENV).to receive(:[]).with('PWN_NONINTERACTIVE').and_return('1')
      expect { load_provider(:providerauth, {}) }.to raise_error(RuntimeError, /Unsupported AI Engine/)
    end

    it 'does not prompt for a missing key while loading a provider configured for noninteractive use' do
      expect(PWN::Auth::Prompt).not_to receive(:mask_password)
      %i[openai anthropic grok gemini openwebui].each do |engine|
        load_provider(engine, key: nil, oauth: { non_interactive: true })
        expect(PWN::Config::Env.dig(:ai, engine, :key)).to be_nil
      end
    end

    it 'uses each selected vault credential on the model catalog without asking for another login' do
      gateway = 'https://gateway.example.test'
      access = 'fixture-catalog-access'
      bearer = { bearer_token: access, expires_at: Time.now.to_i + 3600 }
      providers = {
        openai: [{ oauth: bearer }, 'chatgpt.com', '/backend-api/codex/models', :models],
        grok: [{ oauth: bearer }, 'api.x.ai', '/v1/models', :data],
        anthropic: [{ oauth: { platform_access_token: access } }, 'api.anthropic.com', '/v1/models', :data],
        gemini: [{ oauth: bearer }, 'generativelanguage.googleapis.com', '/v1beta/models', :models],
        openwebui: [{ base_uri: gateway, oauth: bearer.merge(gateway_uri: gateway) }, 'gateway.example.test', '/api/v1/models', :data],
        ollama: [{ oauth: false }, '127.0.0.1', '/api/tags', :models]
      }
      expect(providers.keys.map(&:to_s)).to match_array(PWN::AI::Router::ENGINE_MOD.keys)
      expect(PWN::Auth::Prompt).not_to receive(:mask_password)
      # Keep the actual config loader, adapters, request serialization and response parsing.
      # Replace only the socket I/O; neither a TLS connection nor DNS is needed.
      allow_any_instance_of(Net::HTTP).to receive(:connect)
      requests = []
      body = nil
      allow_any_instance_of(Net::HTTP).to receive(:request) do |http, req, *, &block|
        requests << [http.address, req.method, req.path.partition('?').first, req['Authorization'], req['X-Api-Key'], req['X-Goog-Api-Key']]
        io = Net::BufferedIO.new(StringIO.new("HTTP/1.1 200 OK\r\nContent-Length: #{body.bytesize}\r\n\r\n#{body}"))
        Net::HTTPResponse.read_new(io).tap { |response| response.reading_body(io, true) { block&.call(response) } }
      end
      providers.each do |engine, (config, host, path, field)|
        load_provider(engine, config)
        adapter = Object.const_get(PWN::AI::Router::ENGINE_MOD.fetch(PWN::Config::Env.dig(:ai, :active).to_s))
        body = JSON.generate(field => [{ id: 'fixture-model', slug: 'fixture-model' }])
        requests.clear
        catalog = adapter.get_models
        rows = engine == :openai ? catalog.fetch(:data) : catalog
        expect(rows).to contain_exactly(include(id: 'fixture-model'))
        expect(requests).to eq([[host, 'GET', path, engine == :ollama ? nil : "Bearer #{access}", nil, nil]])
      end
    end

    it 'masks both provider token aliases without hiding expiry or client identification' do
      shown = described_class.redact_sensitive_artifacts(config: { oauth: { access_token: 'fixture-access', id_token: 'fixture-id', client_id: 'public', expires_at: 123 } })
      expect(shown.to_s).not_to include('fixture-access', 'fixture-id')
      expect(shown[:oauth]).to include(client_id: 'public', expires_at: 123)
    end
  end
end
