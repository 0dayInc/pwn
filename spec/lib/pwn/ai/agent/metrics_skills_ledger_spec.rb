# frozen_string_literal: true

require 'spec_helper'

# The RSI loop for skills: what a mission loaded is written next to how it
# ended, priors reweight the next retrieval, and a skill that keeps riding on
# failed missions becomes one review outcome per window.
describe PWN::AI::Agent::Metrics, 'skills in the mission ledger' do
  include_context 'pwn tmp sandbox'

  let(:learning) { PWN::AI::Agent::Learning::Learning }

  before do
    allow(Dir).to receive(:home).and_return(@tmp)
    stub_const('PWN::AI::Agent::Metrics::MISSION_FILE', File.join(@tmp, 'mission_metrics.jsonl'))
    stub_const('PWN::AI::Agent::SkillReview::LEDGER', File.join(@tmp, 'skill_review.jsonl'))
    Thread.current[:pwn_mission_counters] = nil
    PWN::AI::Agent::SkillLoader.reset!
  end

  after do
    Thread.current[:pwn_mission_counters] = nil
    PWN::AI::Agent::SkillLoader.reset!
  end

  it 'records the TASK SKILLS of the mission on its row and notes reuse for the skill review ledger' do
    expect(PWN::AI::Agent::SkillReview).to receive(:note_reuse).with(name: 'web-application-penetration-testing', retrieved: true, reused: true, regressed: false)
    described_class.mission_begin!(request: 'scan lab.test and report', intent: :act)
    expect(PWN::AI::Agent::SkillLoader.loaded).to eq([])
    PWN::AI::Agent::SkillLoader.note_loaded!(names: %w[web-application-penetration-testing])
    described_class.mission_close!(status: 'complete', engine: :ollama)
    row = described_class.missions(limit: 1).first
    expect(row[:skills_loaded]).to eq(%w[web-application-penetration-testing])
    expect(row[:success]).to be(true)
    expect(PWN::AI::Agent::SkillLoader.loaded).to eq([])
  end

  it 'lists the skills of the cheapest completions under MISSION PRIORS' do
    4.times do |i|
      described_class.record_mission(request: 'scan', request_class: 'act/net', elapsed: 10 + i, hops: 2, tool_calls: 2,
                                     skills_loaded: i < 3 ? %w[penetration-testing] : %w[other], status: 'complete', success: true)
    end
    text = described_class.mission_priors(request_class: 'act/net')
    expect(text).to include('MISSION PRIORS', 'proven skills: penetration-testing')
  end

  it 'writes one failed RSI outcome for a skill that rides on failed missions while the class succeeds without it' do
    3.times do
      described_class.record_mission(request: 'scan', request_class: 'act/net', elapsed: 1, hops: 2, tool_calls: 1,
                                     skills_loaded: %w[stale-skill], status: 'incomplete', success: false)
    end
    3.times do
      described_class.record_mission(request: 'scan', request_class: 'act/net', elapsed: 1, hops: 2, tool_calls: 1,
                                     skills_loaded: %w[good-skill], status: 'complete', success: true)
    end
    allow(described_class).to receive(:mission_trend).and_return(nil)
    2.times { learning.rsi_tick(request: 'scan lab.test', request_class: 'act/net') }
    rows = learning.outcomes(limit: 20).select { |row| row[:task].to_s.start_with?('RSI skill review') }
    expect(rows.length).to eq(1)
    expect(rows.first[:task]).to eq('RSI skill review stale-skill')
    expect(rows.first[:success]).to be(false)
    expect(rows.first[:details]).to include('completed 0/3 missions', 'class rate 0.5', 'skills_update')
    expect(rows.first[:tags]).to include('rsi', 'skill', 'stale-skill')
  end

  it 'lists learning outcomes that share the request vocabulary first' do
    learning.note_outcome(task: 'Rotate the API keys in vault', success: true, details: 'done', tags: %w[ops])
    learning.note_outcome(task: 'Scan lab.test for exposed services', success: false, details: 'nmap blocked by egress policy', tags: %w[scan])
    ctx = learning.to_context(limit: 5, request: 'scan lab.test for exposed services again')
    expect(ctx.index('Scan lab.test')).to be < ctx.index('Rotate the API keys')
  end
end
