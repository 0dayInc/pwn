# frozen_string_literal: true

require 'spec_helper'

# The offensive evidence chain must be reachable as native tools whenever the
# request is offensive work, with or without the keyword router.
describe PWN::AI::Agent::Registry, 'domain pins' do
  include_context 'pwn tmp sandbox'

  let(:request) do
    'Exhaustively analyze the OWASP SecureBank docker application currently running, for vulnerabilities (http://127.0.0.1). ' \
      'Ensure no source code is reviewed (black box). Save a PDF report to /tmp/securebank_pentest/container_pentest-PWN.pdf'
  end

  before { described_class.eager_load! }

  it 'classifies offensive wording that never says pentest' do
    expect(described_class.domain_classes(query: request)).to eq(%i[pentest reporting])
    expect(described_class.domain_classes(query: 'Reverse engineer /tmp/firmware.bin and write a working exploit')).to include(:re, :exploitation)
    expect(described_class.domain_classes(query: 'Fuzz the parser with AFL++ and triage crashes')).to eq([:fuzzing])
    expect(described_class.domain_classes(query: 'Capture and decode the 433 MHz remote with HackRF and replay it')).to eq([])
    expect(described_class.domain_classes(query: 'what time is it')).to eq([])
    expect(described_class.domain_classes(query: '')).to eq([])
  end

  it 'pins the full evidence chain for hosted engines and the lean spine for local ones' do
    full = described_class.domain_pin_names(query: request, lean: false)
    expect(full).to include('engagement_open', 'recon_run', 'nmap_scan', 'nuclei_scan', 'http_replay', 'browser_goto',
                            'finding_record', 'finding_report', 'verify', 'chain_score', 'artifacts_list')
    lean = described_class.domain_pin_names(query: request, lean: true)
    expect(lean).to include('engagement_open', 'recon_run', 'nmap_scan', 'nuclei_scan', 'http_replay', 'finding_record', 'finding_report', 'verify', 'chain_score')
    expect(lean).not_to include('browser_act', 'http_proxy_start', 'pty_open', 'loot_query')
    expect(lean.length).to be < full.length
    expect(described_class.domain_pin_names(query: 'what time is it')).to eq([])
  end

  it 'offers the full pins beside CORE_TOOLS for a hosted engine even when the pool is core_only' do
    PWN::Config::Env[:ai][:active] = :openai
    names = described_class.definitions(core_only: true, relevance: request).map { |tool| tool[:function][:name] }
    expect(names).to include(*described_class::CORE_TOOLS)
    expect(names).to include('nmap_scan', 'finding_record', 'finding_report', 'verify', 'engagement_open', 'browser_goto', 'http_proxy_start')
    expect(names).not_to include('extro_rf_tune', 'reward_export_dpo', 'sandbox_fuzz')

    plain = described_class.definitions(core_only: true, relevance: 'List the files in this directory').map { |tool| tool[:function][:name] }
    expect(plain - described_class::CORE_TOOLS - ['mcp']).to eq([])
  end

  it 'uses the lean subset when the active engine is local' do
    expect(PWN::Config::Env.dig(:ai, :active)).to eq(:ollama)
    names = described_class.definitions(core_only: true, relevance: request).map { |tool| tool[:function][:name] }
    expect(names).to include('nmap_scan', 'finding_record', 'finding_report', 'verify', 'engagement_open')
    expect(names).not_to include('browser_act', 'http_proxy_start', 'loot_query')
  end
end
