# frozen_string_literal: true

require 'spec_helper'

# Schema 25: ai.agent.skill_rag joins the template and reaches an existing
# vault through the ordinary backfill, with operator values left alone.
RSpec.describe PWN::Config::Migrate, 'schema 25 skill_rag' do
  include_context 'pwn tmp sandbox'

  let(:template) { PWN::Config::Mgmt.env_template }
  let(:path) { File.join(@tmp, 'selected.yaml') }
  let(:access) { { key: SecureRandom.base64(32), iv: SecureRandom.base64(16) } }
  let(:io) { StringIO.new }
  let(:options) { { pwn_env_path: path, pwn_dec_path: "#{path}.decryptor", backup: false, io: io } }

  it 'ships the retrieval knobs in the template with engine defaults left to nil' do
    expect(template[:ai][:agent][:skill_rag]).to eq(enabled: true, top_k: nil, module_k: nil, budget_bytes: nil)
    expect(described_class::SCHEMA_VERSION).to be >= 25
    expect(described_class::MIGRATIONS).to have_key(25)
  end

  it 'backfills a schema 24 vault with skill_rag and keeps an operator budget that is already set' do
    document = PWN::Config::Mgmt.env_template
    document[:ai][:agent].delete(:skill_rag)
    document[:ai][:agent][:plan_first] = true
    File.binwrite(path, PWN::Vault.encrypt_data(access.merge(data: YAML.dump(document))))
    File.write(described_class::SCHEMA_FILE, JSON.generate(schema: 24))

    expect(described_class.run(options.merge(access))[:applied_migrations]).to eq((25..described_class::SCHEMA_VERSION).to_a)
    expect(io.string).to include('ai.agent.skill_rag')
    saved = PWN::Vault.dump(access.merge(file: path))
    expect(saved[:ai][:agent][:skill_rag]).to eq(enabled: true, top_k: nil, module_k: nil, budget_bytes: nil)
    expect(saved[:ai][:agent][:plan_first]).to be(true)

    saved[:ai][:agent][:skill_rag] = { enabled: true, top_k: 5, module_k: 1, budget_bytes: 12_000 }
    File.binwrite(path, PWN::Vault.encrypt_data(access.merge(data: YAML.dump(saved))))
    File.write(described_class::SCHEMA_FILE, JSON.generate(schema: 24))
    described_class.run(options.merge(access))
    expect(PWN::Vault.dump(access.merge(file: path))[:ai][:agent][:skill_rag]).to eq(enabled: true, top_k: 5, module_k: 1, budget_bytes: 12_000)
  end
end
