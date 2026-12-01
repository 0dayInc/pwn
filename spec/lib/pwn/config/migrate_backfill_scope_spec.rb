# frozen_string_literal: true

require 'spec_helper'

RSpec.describe PWN::Config::Migrate, 'backfill scope' do
  include_context 'pwn tmp sandbox'

  let(:template) { PWN::Config::Mgmt.env_template }
  let(:path) { File.join(@tmp, 'selected.yaml') }
  let(:access) { { key: SecureRandom.base64(32), iv: SecureRandom.base64(16) } }
  let(:io) { StringIO.new }
  let(:options) { { pwn_env_path: path, pwn_dec_path: "#{path}.decryptor", backup: false, io: io } }

  def leftover_document
    document = PWN::Config::Mgmt.env_template
    document[:ai][:ai] = { memory: { provider: 'operator-store' }, sessions: document[:ai][:sessions].dup, cron: document[:ai][:cron].dup }
    document[:ai][:providers][:ollama][:prompt_budget][:ai] = { memory: 41 }
    document
  end

  it 'fills a missing key without moving nested memory, sessions or cron settings' do
    user = PWN::Config::Mgmt.env_template
    user[:ai][:memory][:provider] = 'operator-store'
    user[:ai][:providers][:ollama][:prompt_budget][:memory] = 41
    user[:runtime][:repl][:mesh].delete(:theme)

    merged = described_class.send(:deep_defaults, user: user, tmpl: template)

    expect(merged[:ai]).not_to have_key(:ai)
    expect(merged[:ai][:memory][:provider]).to eq('operator-store')
    expect(merged[:ai][:providers][:ollama][:prompt_budget]).not_to have_key(:ai)
    expect(merged[:ai][:providers][:ollama][:prompt_budget][:memory]).to eq(41)
    expect(merged[:runtime][:repl][:mesh][:theme]).to eq(template[:runtime][:repl][:mesh][:theme])
  end

  it 'keeps a scalar provider OAuth choice under ai.providers' do
    merged = described_class.send(:deep_defaults, user: { ai: { providers: { grok: { oauth: false } } } }, tmpl: template)

    expect(merged[:ai][:providers][:grok][:oauth]).to be(false)
    expect(described_class.send(:missing_paths, tmpl: template, user: merged)).to be_empty
  end

  it 'folds settings left under a nested ai key back onto their paths with the stored values' do
    document = leftover_document

    PWN::Config::Mgmt.relocate_env!(document: document)

    expect(document[:ai]).not_to have_key(:ai)
    expect(document[:ai][:memory]).to include(provider: 'operator-store', enabled: template[:ai][:memory][:enabled])
    expect(document[:ai][:providers][:ollama][:prompt_budget]).not_to have_key(:ai)
    expect(document[:ai][:providers][:ollama][:prompt_budget][:memory]).to eq(41)
    expect(described_class.send(:missing_paths, tmpl: template, user: document)).to be_empty
  end

  it 'rewrites an encrypted vault holding such leftovers once and then leaves it alone' do
    File.binwrite(path, PWN::Vault.encrypt_data(access.merge(data: YAML.dump(leftover_document))))
    File.write(described_class::SCHEMA_FILE, JSON.generate(schema: 23))

    expect(described_class.run(options.merge(access))[:applied_migrations]).to eq((24..described_class::SCHEMA_VERSION).to_a)
    saved = PWN::Vault.dump(access.merge(file: path))
    expect(saved[:ai]).not_to have_key(:ai)
    expect(saved[:ai][:memory][:provider]).to eq('operator-store')
    expect(saved[:ai][:providers][:ollama][:prompt_budget]).to include(memory: 41)
    expect(saved[:ai][:providers][:ollama][:prompt_budget]).not_to have_key(:ai)

    bytes = File.binread(path)
    expect(described_class.run(options.merge(access, fix: true))).to include(applied_migrations: [], fixed: [])
    expect(File.binread(path)).to eq(bytes)
  end
end
