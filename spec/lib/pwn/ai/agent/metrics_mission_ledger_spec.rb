# frozen_string_literal: true

require 'spec_helper'

describe PWN::AI::Agent::Metrics, 'mission efficiency ledger' do
  let(:metrics) { described_class }

  before do
    @ledger_dir = Dir.mktmpdir
    allow(Dir).to receive(:home).and_return(@ledger_dir)
    stub_const('PWN::AI::Agent::Metrics::MISSION_FILE', File.join(@ledger_dir, 'mission_metrics.jsonl'))
    stub_const('PWN::AI::Agent::Metrics::METRICS_FILE', File.join(@ledger_dir, 'metrics.json'))
    Thread.current[:pwn_mission_counters] = nil
  end

  after do
    Thread.current[:pwn_mission_counters] = nil
    FileUtils.rm_rf(@ledger_dir)
  end

  def record(row = {})
    tools = row.fetch(:tools)
    success = row[:success]
    metrics.record_mission(
      request: "fixture #{row[:klass]}", request_class: row[:klass], intent: 'act', engine: 'fixture', elapsed: row[:elapsed],
      hops: row[:hops], tool_calls: row.fetch(:tool_calls, tools.length), tokens: row.fetch(:tokens, row[:hops] * 100), tools: tools,
      status: row[:status] || (success ? 'complete' : 'incomplete'), success: success, session_id: 'fixture-session'
    )
  end

  it 'labels a request by intent and the toolsets Registry.rank puts first' do
    entries = %w[net net file].map { |toolset| instance_double(PWN::AI::Agent::Registry::Entry, toolset: toolset) }
    allow(PWN::AI::Agent::Registry).to receive(:rank).with(query: 'scan lab.test').and_return(entries)
    expect(metrics.request_class(request: 'scan lab.test', intent: :act)).to eq('act/file+net')
    expect(metrics.request_class(request: '', intent: :recall)).to eq('recall')
    expect(metrics.request_class(request: 'what did we decide about nmap', intent: :recall)).to eq('recall')
    allow(PWN::AI::Agent::Registry).to receive(:rank).and_raise(RuntimeError, 'ranking unavailable')
    expect(metrics.request_class(request: 'scan lab.test')).to eq('act')
  end

  it 'counts hops, tools and tokens for the top-level mission only and restores the previous counters' do
    allow(metrics).to receive(:request_class).and_return('act/net')
    outer = metrics.mission_begin!(request: 'scan lab.test', intent: :act)
    expect(outer).to be_nil
    metrics.mission_count!(key: :hops)
    nested_previous = metrics.mission_begin!(request: 'critic', intent: :act, nested: true)
    metrics.mission_count!(key: :hops)
    metrics.mission_count!(key: :tool_calls, tool: 'shell')
    metrics.mission_count!(key: :tokens, by: 250)
    expect(metrics.mission_close!(previous: nested_previous, status: 'complete', nested: true)).to be_nil
    expect(metrics.current_mission_class).to eq('act/net')

    row = metrics.mission_close!(previous: outer, status: 'complete', engine: :ollama, session_id: 'sid-1')
    expect(row).to include(request_class: 'act/net', hops: 2, tool_calls: 1, tokens: 250, tools: ['shell'], status: 'complete', success: true, engine: 'ollama')
    expect(row[:elapsed]).to be >= 0
    expect(Thread.current[:pwn_mission_counters]).to be_nil
    expect(metrics.missions(request_class: 'act/net').length).to eq(1)
    expect(metrics.mission_close!(previous: nil, status: 'complete')).to be_nil
  end

  it 'maps outcome statuses to host-verified success, failure or cancellation' do
    allow(metrics).to receive(:request_class).and_return('act/net')
    %w[complete blocked cancelled].each do |status|
      previous = metrics.mission_begin!(request: 'x', intent: :act)
      metrics.mission_close!(previous: previous, status: status)
    end
    expect(metrics.missions.map { |row| [row[:status], row[:success]] }).to eq([['complete', true], ['blocked', false], ['cancelled', nil]])
  end

  it 'flags a class whose newest missions got slower, costlier or less complete' do
    4.times { record(klass: 'act/net', success: true, hops: 3, elapsed: 30.0, tools: %w[shell pwn_eval]) }
    4.times { record(klass: 'act/net', success: true, hops: 3, elapsed: 50.0, tools: %w[shell pwn_eval]) }
    record(klass: 'act/net', success: nil, hops: 90, elapsed: 900.0, tools: %w[shell], status: 'cancelled')
    trend = metrics.mission_trend(request_class: 'act/net', window: 4)
    expect(trend[:recent]).to include(n: 4, elapsed: 50.0, hops: 3.0, completion_rate: 1.0)
    expect(trend[:prior]).to include(n: 4, elapsed: 30.0)
    expect(trend[:regressions]).to eq([:elapsed])
    expect(trend[:regressed]).to be true

    record(klass: 'act/web', success: true, hops: 2, elapsed: 10.0, tools: %w[shell])
    expect(metrics.mission_trend(request_class: 'act/web', window: 4)).to include(regressed: false, regressions: [])
  end

  it 'flags a completion-rate drop and keeps classes apart' do
    4.times { record(klass: 'act/net', success: true, hops: 2, elapsed: 20.0, tools: %w[shell]) }
    2.times { record(klass: 'act/net', success: true, hops: 2, elapsed: 20.0, tools: %w[shell]) }
    2.times { record(klass: 'act/net', success: false, hops: 2, elapsed: 20.0, tools: %w[shell]) }
    4.times { record(klass: 'act/file', success: false, hops: 9, elapsed: 400.0, tools: %w[shell]) }
    trend = metrics.mission_trend(request_class: 'act/net', window: 4)
    expect(trend[:regressions]).to eq([:completion])
    expect(trend[:recent][:completion_rate]).to eq(0.5)
  end

  it 'summarises priors from host-verified completions and stays silent before three exist' do
    expect(metrics.mission_priors(request_class: 'act/net')).to eq('')
    record(klass: 'act/net', success: true, hops: 2, elapsed: 18.0, tools: %w[pwn_eval shell])
    record(klass: 'act/net', success: true, hops: 3, elapsed: 25.0, tools: %w[pwn_eval shell memory_remember])
    expect(metrics.mission_priors(request_class: 'act/net')).to eq('')
    record(klass: 'act/net', success: true, hops: 2, elapsed: 20.0, tools: %w[pwn_eval shell])
    3.times { record(klass: 'act/net', success: false, hops: 7, elapsed: 120.0, tools: %w[web_fetch shell]) }
    text = metrics.mission_priors(request_class: 'act/net')
    expect(text).to start_with('MISSION PRIORS (requests like this one: 3 host-verified completions of 6)')
    expect(text).to include('typical cost : 2 provider hops, 2 tool calls, ~20s')
    expect(text).to include('proven tools : pwn_eval, shell, memory_remember')
    expect(text).to include('weak tool    : web_fetch completed in 0 of 3 missions that used it')
    expect(text).not_to include('memory_remember completed')
  end

  it 'adds the newest missions to the scoreboard' do
    expect(metrics.scoreboard[:missions]).to include(n: 0, completion_rate: nil, median_elapsed: nil)
    record(klass: 'act/net', success: true, hops: 2, elapsed: 20.0, tools: %w[shell])
    record(klass: 'act/web', success: false, hops: 6, elapsed: 80.0, tools: %w[shell])
    record(klass: 'act/web', success: nil, hops: 1, elapsed: 5.0, tools: %w[shell], status: 'cancelled')
    expect(metrics.scoreboard[:missions]).to include(n: 2, completion_rate: 0.5, median_elapsed: 50.0, median_hops: 4.0, median_tool_calls: 1.0)
  end

  it 'never raises on a corrupt ledger' do
    File.write(metrics::MISSION_FILE, "not json\n")
    expect(metrics.missions).to eq([])
    expect(metrics.mission_trend(request_class: 'act/net')).to include(regressed: false)
    expect(metrics.mission_priors(request_class: 'act/net')).to eq('')
  end
end
