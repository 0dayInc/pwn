# frozen_string_literal: true

require 'spec_helper'

RSpec.describe 'PWN::Setup operational checks' do
  include_context 'pwn tmp sandbox'

  before { allow(Dir).to receive(:home).and_return(@tmp) }

  it 'does not request interactive confirmation for a terminal dry run' do
    allow(ENV).to receive(:[]).and_call_original
    allow(ENV).to receive(:[]).with('TERMINATOR_UUID').and_return('fixture-terminal')
    expect($stdin).not_to receive(:gets)
    result = PWN::Setup.terminal(dry_run: true, io: StringIO.new)
    expect(result).to include(installed: false, reason: :dry_run)
    expect(File).not_to exist(File.join(@tmp, '.config', 'terminator'))
  end

  it 'checks only the selected profile after planning its dependencies' do
    allow(PWN::Setup).to receive(:pkg_manager).and_return(key: :apt, install: 'fixture-install', sudo: false)
    allow(PWN::Setup).to receive(:gem_loadable?).and_return(true)
    allow(PWN::Setup).to receive(:native_library_available?).and_return(false)
    allow(PWN::Setup).to receive(:which).and_return('')
    allow(PWN::Config::Migrate).to receive(:check).and_return(incompatible: [])
    expect(PWN::Setup).not_to receive(:system)
    result = PWN::Setup.deps(profile: :core, distro: :debian, version: 'fixture', dry_run: true, io: StringIO.new)
    expect(result.dig(:check, :ok)).to be(true)
  end

  it 'does not mistake template key descriptions for configured authentication' do
    PWN::Config::Env[:ai][:providers][:grok] = { key: 'required - xAI Grok API Key' }
    expect(PWN::Setup.send(:ai_auth_status, engine: :grok)).to be(:missing)
    PWN::Config::Env[:ai][:providers][:grok][:key] = 'synthetic-fixture-key'
    expect(PWN::Setup.send(:ai_auth_status, engine: :grok)).to be(:key)
  end

  it 'distinguishes a configured credential, a requested login and keyless local access without contacting a provider' do
    expect(PWN::HTTP::TransparentBrowser).not_to receive(:open)
    { openai: { oauth: true }, grok: { oauth: { refresh_token: 'fixture-refresh' } },
      anthropic: { oauth: { platform_access_token: 'fixture-platform' } },
      gemini: { oauth: { bearer_token: 'fixture-access', expires_at: 1 } },
      openwebui: { oauth: { enroll: true, provider: 'oidc' } }, ollama: {} }.each do |engine, config|
      PWN::Config::Env[:ai][engine] = config
    end
    states = %i[openai grok anthropic gemini openwebui ollama].to_h do |engine|
      [engine, PWN::Setup.send(:ai_auth_status, engine: engine)]
    end
    expect(states).to eq(openai: :enrollment, grok: :oauth, anthropic: :oauth, gemini: :expired, openwebui: :enrollment, ollama: :local)
  end

  it 'labels catalog-only credentials and does not mistake the direct Ollama cloud service for a keyless local server' do
    auth = PWN::AI::ProviderAuth
    expect(auth.status(engine: :gemini, config: { oauth: { refresh_token: 'fixture-renewal' } })).to eq(:catalog_oauth)
    gateway = 'https://gateway.example.test'
    session = { bearer_token: 'fixture-session', gateway_uri: gateway, expires_at: Time.now.to_i + 600 }
    expect(auth.status(engine: :openwebui, config: { base_uri: gateway, oauth: session })).to eq(:catalog_oauth)
    expect(auth.status(engine: :ollama, config: { base_uri: 'https://ollama.com' })).to eq(:missing)
    expect(auth.status(engine: :ollama, config: { base_uri: 'http://ollama.example.test' })).to eq(:local)
  end
end
