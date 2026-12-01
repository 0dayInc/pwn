# frozen_string_literal: true

require 'spec_helper'

describe PWN::AI::Capability do
  it 'should display information for authors' do
    expect(described_class).to respond_to :authors
  end

  it 'should display information for existing help method' do
    expect(described_class).to respond_to :help
  end

  it 'does not apply setcap without operator_ack' do
    row = described_class.request(cap: 'cap_net_raw', reason: 'packet')
    expect(row[:needs_ack]).to eq(true)
    expect(row[:ok]).to eq(false)
  end

  it 'reads grantable capabilities from the module namespace key ai.capability.grantable' do
    stub_const('PWN::Config::Env', { ai: { capability: { grantable: %w[cap_net_raw cap_net_admin] } } })
    expect(described_class.grantable_caps).to eq(%w[cap_net_raw cap_net_admin])
    stub_const('PWN::Config::Env', { ai: { capabilities: { grantable: %w[cap_sys_ptrace] } } })
    expect(described_class.grantable_caps).to eq(%w[cap_net_raw])
    expect(described_class.grantable_caps(grantable: %w[cap_net_admin])).to eq(%w[cap_net_admin])
  end
end
