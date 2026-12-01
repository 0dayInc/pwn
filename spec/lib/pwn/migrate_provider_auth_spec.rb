# frozen_string_literal: true

require 'spec_helper'

RSpec.describe PWN::Config::Migrate, 'provider auth vault migration' do
  include_context 'pwn tmp sandbox'

  let(:vault) { PWN::Vault }
  let(:path) { File.join(@tmp, 'selected.yaml') }
  let(:access) { { key: SecureRandom.base64(32), iv: SecureRandom.base64(16) } }
  let(:io) { StringIO.new }
  let(:options) { { pwn_env_path: path, pwn_dec_path: "#{path}.decryptor", backup: false, io: io } }

  def write_prior_vault(document)
    File.binwrite(path, vault.encrypt_data(access.merge(data: YAML.dump(document))))
    File.write(described_class::SCHEMA_FILE, JSON.generate(schema: 12))
  end

  def vault_revision
    [File.stat(path).ino, Digest::SHA256.file(path).hexdigest]
  end

  it 'backfills the template under saved provider grants on a schema-only upgrade' do
    secret = SecureRandom.hex(20)
    prior = PWN::Config::Mgmt.env_template
    prior[:local_settings] = { names: ['custom'], pinned: false }
    ai = prior.fetch(:ai)
    ai[:active] = 'gemini'
    providers = ai.fetch(:providers)
    providers.fetch(:gemini).delete(:oauth)
    providers.fetch(:gemini)[:key] = "api-#{secret}"
    providers.fetch(:openwebui)[:oauth] = { provider: 'fixture-sso', bearer_token: "web-#{secret}", enroll: true }
    providers.fetch(:anthropic)[:oauth] = {
      bearer_token: "old-#{secret}", refresh_token: "legacy-#{secret}", client_id: 'old-client', beta_flags: '', custom: [nil, false]
    }
    write_prior_vault(prior)
    expected = vault.dump(access.merge(file: path))

    expect(described_class.needed?).to be(true)
    missing = described_class.vault_drift(options.merge(access)).fetch(:missing)
    expect(missing).to include('ai.providers.gemini.oauth', 'ai.providers.openwebui.oauth.expires_at', 'ai.providers.anthropic.oauth.platform_access_token')
    expect(described_class.run(options.merge(access))[:applied_migrations]).to eq((13..described_class::SCHEMA_VERSION).to_a)
    expect(described_class.installed_schema).to eq(described_class::SCHEMA_VERSION)
    expect(vault.file_encrypted?(file: path)).to be(true)

    defaults = PWN::Config::Mgmt.env_template.fetch(:ai).fetch(:providers)
    %i[gemini openwebui anthropic].each do |provider|
      saved = expected.fetch(:ai).fetch(:providers).fetch(provider)
      saved[:oauth] = defaults.fetch(provider).fetch(:oauth).merge(saved.fetch(:oauth, {}))
    end
    migrated = vault.dump(access.merge(file: path))
    expect(migrated == expected).to be(true), 'vault changed beyond the missing OAuth defaults'
    ai = migrated.fetch(:ai).fetch(:providers)
    expect(ai.dig(:gemini, :oauth).keys).to include(:client_id, :client_secret, :quota_project, :enroll, :bearer_token, :refresh_token, :expires_at)
    expect(ai.dig(:gemini, :oauth, :enroll)).to be_falsey
    expect(ai.dig(:openwebui, :oauth).keys).to include(:provider, :enroll, :bearer_token, :expires_at, :gateway_uri)
    expect(ai.dig(:anthropic, :oauth).keys).to include(:platform_access_token)
    expect([secret, *access.values].none? { |value| io.string.include?(value) }).to be(true)

    revision = vault_revision
    expect(described_class.run(options.merge(access, fix: true))).to include(applied_migrations: [], fixed: [])
    expect(vault_revision).to eq(revision)
  end

  it 'keeps an existing Gemini client and platform token while defaulting an absent Open WebUI grant' do
    secret = SecureRandom.hex(20)
    client = {
      client_id: 'owned-app', client_secret: "client-#{secret}", quota_project: 'owned-project', refresh_token: "refresh-#{secret}", enroll: false
    }
    write_prior_vault(ai: {
                        gemini: { oauth: client }, anthropic: { oauth: { platform_access_token: "platform-#{secret}" } },
                        openwebui: { model: 'selected-model' }
                      })

    described_class.run(options.merge(access))
    ai = vault.dump(access.merge(file: path)).fetch(:ai).fetch(:providers)
    defaults = PWN::Config::Mgmt.env_template.fetch(:ai).fetch(:providers)
    expect(ai.dig(:gemini, :oauth) == defaults.fetch(:gemini).fetch(:oauth).merge(client)).to be(true)
    expect(ai.dig(:anthropic, :oauth, :platform_access_token) == "platform-#{secret}").to be(true)
    expect(ai.dig(:openwebui, :oauth) == defaults.fetch(:openwebui).fetch(:oauth)).to be(true)
    expect(ai.dig(:openwebui, :oauth, :enroll)).to be_falsey
    expect(ai.dig(:openwebui, :model)).to eq('selected-model')
    expect(io.string.include?(secret)).to be(false)
  end

  it 'preserves explicit provider OAuth selectors instead of replacing them with mappings' do
    choices = { gemini: false, openwebui: true, anthropic: nil, grok: true, openai: false }
    write_prior_vault(ai: choices.transform_values { |choice| { oauth: choice } })

    described_class.run(options.merge(access))
    ai = vault.dump(access.merge(file: path)).fetch(:ai).fetch(:providers)
    expect(choices.keys.reject { |provider| ai.fetch(provider).fetch(:oauth) == choices.fetch(provider) }).to be_empty
    expect(described_class.vault_drift(options.merge(access)).fetch(:missing)).to be_empty

    revision = vault_revision
    expect(described_class.run(options.merge(access, fix: true))).to include(applied_migrations: [], fixed: [])
    expect(vault_revision).to eq(revision)
  end

  it 'skips an inaccessible encrypted vault without prompting; a later fix can retry' do
    write_prior_vault(ai: { active: 'gemini' })
    revision = vault_revision
    allow(ENV).to receive(:fetch).and_call_original
    %w[PWN_DECRYPTOR_KEY PWN_DECRYPTOR_IV].each { |name| allow(ENV).to receive(:fetch).with(name, nil).and_return(nil) }
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)

    expect(described_class.run(options)[:applied_migrations]).to eq((13..described_class::SCHEMA_VERSION).to_a)
    expect(described_class.installed_schema).to eq(described_class::SCHEMA_VERSION)
    expect(io.string.include?('vault access unavailable')).to be(true)
    expect(vault_revision).to eq(revision)
    retry_report = described_class.run(options.merge(access, fix: true))
    expect(retry_report[:applied_migrations]).to be_empty
    expect(retry_report[:fixed]).to include(a_hash_including(rel: 'pwn.yaml', added: be_positive))
  end

  it 'reports a vault write failure without echoing sensitive exception text' do
    secret = SecureRandom.hex(20)
    write_prior_vault(ai: { gemini: { key: secret } })
    revision = vault_revision
    allow(File).to receive(:rename).and_call_original
    allow(File).to receive(:rename).with(anything, path).and_raise(IOError, "backend diagnostic: #{secret}")

    described_class.run(options.merge(access))
    expect(io.string.include?('IOError')).to be(true)
    expect(io.string.include?(secret)).to be(false)
    expect(vault_revision).to eq(revision)
  end
end
