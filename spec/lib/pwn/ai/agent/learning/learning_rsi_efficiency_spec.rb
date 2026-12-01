# frozen_string_literal: true

require 'spec_helper'

describe PWN::AI::Agent::Learning::Learning, 'rsi_tick mission efficiency' do
  include_context 'pwn tmp sandbox'

  let(:metrics) { PWN::AI::Agent::Metrics }

  before do
    allow(Dir).to receive(:home).and_return(@tmp)
    stub_const('PWN::AI::Agent::Metrics::MISSION_FILE', File.join(@tmp, 'mission_metrics.jsonl'))
    stub_const('PWN::AI::Agent::Metrics::METRICS_FILE', File.join(@tmp, 'metrics.json'))
    allow(metrics).to receive(:esr).and_return(rate: 0.5)
    allow(metrics).to receive(:asr).and_return(rate: 0.5)
    allow(metrics).to receive(:previous_rates).and_return(esr: 0.5, asr: 0.5)
    allow(metrics).to receive(:snapshot_rates)
    Thread.current[:pwn_mission_counters] = nil
  end

  after { Thread.current[:pwn_mission_counters] = nil }

  def ledger(klass:, elapsed:, success: true, rows: 4)
    rows.times do
      metrics.record_mission(request: 'scan lab.test', request_class: klass, intent: 'act', engine: 'fixture', elapsed: elapsed,
                             hops: 3, tool_calls: 2, tokens: 300, tools: %w[shell pwn_eval], status: success ? 'complete' : 'incomplete', success: success)
    end
  end

  it 'writes a failed rsi efficiency outcome when requests like this one got slower' do
    ledger(klass: 'act/net', elapsed: 20.0, rows: 6)
    ledger(klass: 'act/net', elapsed: 40.0, rows: 6)
    expect(described_class).to receive(:note_outcome).with(hash_including(task: 'RSI mission efficiency regressed', success: false, tags: %w[rsi efficiency elapsed])).and_call_original
    tick = described_class.rsi_tick(request: 'scan lab.test', request_class: 'act/net')
    expect(tick[:regressed]).to be false
    expect(tick[:efficiency]).to include(request_class: 'act/net', regressed: true, regressions: [:elapsed])
    expect(described_class.outcomes(limit: 5).first).to include(task: 'RSI mission efficiency regressed', success: false)
    expect(described_class.rsi_tick(request: 'scan lab.test', request_class: 'act/net')[:efficiency]).to include(regressed: true)
    expect(described_class.outcomes(limit: 20).count { |row| row[:task] == 'RSI mission efficiency regressed' }).to eq(1)
  end

  it 'uses the running mission class, stays quiet without a regression and never raises' do
    ledger(klass: 'act/web', elapsed: 20.0, rows: 8)
    Thread.current[:pwn_mission_counters] = { request_class: 'act/web' }
    expect(described_class).not_to receive(:note_outcome)
    tick = described_class.rsi_tick(request: 'scan lab.test')
    expect(tick[:efficiency]).to include(request_class: 'act/web', regressed: false)

    allow(metrics).to receive(:mission_trend).and_raise(RuntimeError, 'ledger unavailable')
    expect(described_class.rsi_tick(request: 'scan lab.test')[:efficiency]).to be_nil
  end
end
