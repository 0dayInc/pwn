# frozen_string_literal: true

require 'spec_helper'

# Schema 26: the two tuning numbers the template used to ship as fixed
# values — history_tool_max_chars 2000 and reward_llm_timeout 12 — are now
# derived at run time (engine window, measured hop latency). A vault still
# holding the shipped number is retuned to nil (= auto); a value the
# operator changed is left alone.
RSpec.describe PWN::Config::Migrate, 'schema 26 retired tuning defaults' do
  include_context 'pwn tmp sandbox'

  let(:template) { PWN::Config::Mgmt.env_template }
  let(:path) { File.join(@tmp, 'selected.yaml') }
  let(:access) { { key: SecureRandom.base64(32), iv: SecureRandom.base64(16) } }
  let(:io) { StringIO.new }
  let(:options) { { pwn_env_path: path, pwn_dec_path: "#{path}.decryptor", backup: false, io: io } }

  it 'ships both knobs as nil (auto) and registers the migration' do
    expect(template[:ai][:agent]).to include(history_tool_max_chars: nil, reward_llm_timeout: nil, history_keep_tool_pairs: nil)
    expect(described_class::SCHEMA_VERSION).to be >= 27
    expect(described_class::MIGRATIONS).to have_key(26)
    expect(described_class::MIGRATIONS).to have_key(27)
  end

  it 'retunes the shipped numbers to auto and keeps operator-set values' do
    document = PWN::Config::Mgmt.env_template
    document[:ai][:agent][:history_tool_max_chars] = 2_000
    document[:ai][:agent][:reward_llm_timeout] = 12
    document[:ai][:agent][:history_keep_tool_pairs] = 6
    File.binwrite(path, PWN::Vault.encrypt_data(access.merge(data: YAML.dump(document))))
    File.write(described_class::SCHEMA_FILE, JSON.generate(schema: 25))

    expect(described_class.run(options.merge(access))[:applied_migrations]).to eq((26..described_class::SCHEMA_VERSION).to_a)
    expect(io.string).to include('history_tool_max_chars', 'reward_llm_timeout', 'history_keep_tool_pairs')
    saved = PWN::Vault.dump(access.merge(file: path))
    expect(saved[:ai][:agent]).to include(history_tool_max_chars: nil, reward_llm_timeout: nil, history_keep_tool_pairs: nil)

    saved[:ai][:agent][:history_tool_max_chars] = 3_500
    saved[:ai][:agent][:reward_llm_timeout] = 45
    saved[:ai][:agent][:history_keep_tool_pairs] = 10
    File.binwrite(path, PWN::Vault.encrypt_data(access.merge(data: YAML.dump(saved))))
    File.write(described_class::SCHEMA_FILE, JSON.generate(schema: 25))
    described_class.run(options.merge(access))
    expect(PWN::Vault.dump(access.merge(file: path))[:ai][:agent]).to include(history_tool_max_chars: 3_500, reward_llm_timeout: 45, history_keep_tool_pairs: 10)
  end
end
