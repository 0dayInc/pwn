# frozen_string_literal: true

require 'spec_helper'

describe PWN::AI::Agent::Loop, 'mission efficiency ledger' do
  include_context 'pwn tmp sandbox'

  let(:metrics) { PWN::AI::Agent::Metrics }
  let(:sid) { PWN::AI::Sessions.create(title: 'fixture')[:id] }

  before do
    allow(Dir).to receive(:home).and_return(@tmp)
    stub_const('PWN::AI::Agent::Metrics::MISSION_FILE', File.join(@tmp, 'mission_metrics.jsonl'))
    allow(described_class).to receive(:should_auto_introspect?).and_return(false)
    allow(PWN::AI::Agent::Registry).to receive(:rank).and_return([])
    @agent_cfg[:plan_first] = false
    Thread.current[:pwn_mission_counters] = nil
  end

  after { Thread.current[:pwn_mission_counters] = nil }

  it 'records one row per top-level request with its hops, tool calls and tokens' do
    calls = 0
    allow(described_class).to receive(:invoke_provider_chat) do
      calls += 1
      usage = { prompt_tokens: 40 * calls, completion_tokens: 10, total_tokens: (40 * calls) + 10 }
      described_class.send(:publish_usage, response: { usage: usage }, engine: :fixture)
      if calls == 1
        { role: 'assistant', content: '', tool_calls: [{ id: 'call_1', type: 'function', function: { name: 'shell', arguments: JSON.generate(command: 'printf lemon') } }] }
      else
        { role: 'assistant', content: 'Yellow.' }
      end
    end
    described_class.run(request: 'What color is a lemon?', session_id: sid, system_role_content: 'fixture',
                        verification_contract: { root: @tmp, requirements: ['What color is a lemon?'], checks: [{ kind: :answer, requirement: 'What color is a lemon?', expected: 'Yellow.' }] })
    rows = metrics.missions
    expect(rows.length).to eq(1)
    expect(rows.first).to include(request: 'What color is a lemon?', status: 'complete', success: true, hops: 2, tool_calls: 1, tools: ['shell'], tokens: 140)
    expect(rows.first[:request_class]).to start_with(rows.first[:intent])
    expect(rows.first[:elapsed]).to be >= 0
    expect(Thread.current[:pwn_mission_counters]).to be_nil
  end

  it 'records a blocked mission as not completed and skips the ledger when the flag is off' do
    allow(described_class).to receive(:call_engine).and_return(role: 'assistant', content: 'Yellow.')
    described_class.run(request: 'What color is a lemon?', session_id: sid, system_role_content: 'fixture', nested: true)
    expect(metrics.missions).to eq([])

    @agent_cfg[:mission_ledger] = false
    described_class.run(request: 'What color is a lemon?', session_id: sid, system_role_content: 'fixture')
    expect(metrics.missions).to eq([])
    @agent_cfg.delete(:mission_ledger)

    allow(described_class).to receive(:call_engine).and_raise(Interrupt, 'fixture cancel')
    expect { described_class.run(request: 'Scan lab.test for exposed services', session_id: sid, system_role_content: 'fixture') }.to raise_error(Interrupt)
    expect(metrics.missions.map { |row| [row[:status], row[:success]] }).to eq([['cancelled', nil]])
  end
end
