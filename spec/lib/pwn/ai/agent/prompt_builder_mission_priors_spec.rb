# frozen_string_literal: true

require 'spec_helper'

describe PWN::AI::Agent::PromptBuilder, 'mission priors block' do
  include_context 'pwn tmp sandbox'

  let(:metrics) { PWN::AI::Agent::Metrics }
  let(:priors) { "MISSION PRIORS (requests like this one: 3 host-verified completions of 4)\n  typical cost : 2 provider hops, 2 tool calls, ~20s\n  proven tools : pwn_eval, shell\n" }

  before do
    allow(Dir).to receive(:home).and_return(@tmp)
    stub_const('PWN::AI::Agent::Metrics::MISSION_FILE', File.join(@tmp, 'mission_metrics.jsonl'))
    allow(metrics).to receive(:request_class).and_return('act/net')
    allow(metrics).to receive(:mission_priors).with(request_class: 'act/net').and_return(priors)
    Thread.current[:pwn_mission_counters] = nil
  end

  after { Thread.current[:pwn_mission_counters] = nil }

  it 'adds the priors of the request class to act prompts as an uncached dynamic block' do
    prompt = described_class.build(request: 'scan lab.test for exposed services', intent: :act)
    expect(prompt).to include(priors)
    expect(prompt.index('MISSION PRIORS')).to be > prompt.index('ENVIRONMENT')
    parts = PWN::AI::Agent::PromptCache.split_system(text: prompt)
    expect(parts[:static]).not_to include('MISSION PRIORS')
    expect(parts[:dynamic]).to include('MISSION PRIORS')
  end

  it 'prefers the class of the running mission and honours the ai.agent.mission_priors flag' do
    Thread.current[:pwn_mission_counters] = { request_class: 'act/web' }
    allow(metrics).to receive(:mission_priors).with(request_class: 'act/web').and_return("MISSION PRIORS (web)\n")
    expect(described_class.build(request: 'scan lab.test for exposed services', intent: :act)).to include('MISSION PRIORS (web)')
    @agent_cfg[:mission_priors] = false
    expect(described_class.build(request: 'scan lab.test for exposed services', intent: :act)).not_to include('MISSION PRIORS')
  end

  it 'keeps thin conversational prompts free of priors and survives a ledger failure' do
    expect(described_class.build(request: 'hello there', mode: :conversation)).not_to include('MISSION PRIORS')
    allow(metrics).to receive(:mission_priors).and_raise(RuntimeError, 'ledger unavailable')
    expect(described_class.build(request: 'scan lab.test for exposed services', intent: :act)).to include('TOOL USE')
  end
end
