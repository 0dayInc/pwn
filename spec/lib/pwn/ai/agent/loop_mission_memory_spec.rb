# frozen_string_literal: true

require 'spec_helper'
require 'json'

# Lessons from mission da744201: the evidence stores must be reachable from
# a sandboxed mission, a bounced text reply must not be pinned in history,
# and the final text must reach the request log on every exit path.
describe PWN::AI::Agent::Loop, 'mission memory and exits' do
  include_context 'pwn tmp sandbox'

  let(:sid) { PWN::AI::Sessions.create(title: 'fixture')[:id] }
  let(:request) { 'Analyze the web app at http://127.0.0.1 for vulnerabilities and save the PDF report to /tmp/webapp/report.pdf' }

  before do
    allow(Dir).to receive(:home).and_return(@tmp)
    stub_const('PWN::AI::Agent::Metrics::MISSION_FILE', File.join(@tmp, 'mission_metrics.jsonl'))
    allow(described_class).to receive(:should_auto_introspect?).and_return(false)
    allow(PWN::AI::Agent::Registry).to receive(:rank).and_return([])
    @agent_cfg.merge!(plan_first: false, task_summary_llm: false, auto_introspect: false)
    Thread.current[:pwn_mission_counters] = nil
  end

  after do
    Thread.current[:pwn_mission_counters] = nil
    PWN::AI::Agent::Progress.reset!
  end

  def pair(num, body = 'tool output')
    [{ role: 'assistant', content: '', tool_calls: [{ id: "c#{num}", function: { name: 'shell', arguments: '{}' } }] },
     { role: 'tool', tool_call_id: "c#{num}", name: 'shell', content: body }]
  end

  describe 'compact_history!' do
    it 'lets a bounced text reply and its nudge age out instead of pinning them after the request' do
      bounced = { role: 'assistant', content: "#{PWN::AI::Agent::Progress::BOUNCED_REPLY_MARK}; 19000 chars elided]\nKnown endpoints..." }
      nudge = { role: 'user', content: '[pwn-ai] The original request is not evidenced yet. unmet=deliverable_missing:/tmp/webapp/report.pdf' }
      messages = [{ role: 'system', content: 'sys' }, { role: 'user', content: request }, bounced, nudge]
      10.times { |n| messages.concat(pair(n, "out #{n}")) }
      described_class.send(:compact_history!, messages: messages, keep_pairs: 3)
      expect(messages.map { |m| m[:content].to_s[0, 12] }).not_to include(PWN::AI::Agent::Progress::BOUNCED_REPLY_MARK[0, 12])
      expect(messages.none? { |m| m[:content].to_s.start_with?('[pwn-ai] The original') }).to be(true)
      expect(messages[1][:content]).to eq(request)
      expect(messages.count { |m| m[:role].to_s == 'tool' }).to eq(3)
    end

    it 'keeps the PROGRESS message and the PLAN with the request' do
      progress = { role: 'user', content: "#{PWN::AI::Agent::Progress::MARK} (host-verified)\n- tool calls: shell×9" }
      messages = [{ role: 'system', content: 'sys' }, { role: 'user', content: request }, progress]
      10.times { |n| messages.concat(pair(n, "out #{n}")) }
      described_class.send(:compact_history!, messages: messages, keep_pairs: 2)
      expect(messages[2]).to eq(progress)
      expect(messages.count { |m| m[:role].to_s == 'tool' }).to eq(2)
    end
  end

  describe 'Progress.trim_bounced_reply!' do
    it 'keeps only the head of a long text-only reply and leaves short or tool-calling replies alone' do
      long = { role: 'assistant', content: 'x' * 5_000 }
      messages = [{ role: 'user', content: request }, long]
      PWN::AI::Agent::Progress.trim_bounced_reply!(messages: messages, text: long[:content])
      expect(messages.last[:content]).to start_with(PWN::AI::Agent::Progress::BOUNCED_REPLY_MARK)
      expect(messages.last[:content]).to include('3800 chars elided')
      expect(messages.last[:content].length).to be < 1_400
      short = { role: 'assistant', content: 'done' }
      messages << short
      PWN::AI::Agent::Progress.trim_bounced_reply!(messages: messages, text: 'done')
      expect(messages.last).to equal(short)
      calling = pair(1).first
      messages << calling
      PWN::AI::Agent::Progress.trim_bounced_reply!(messages: messages, text: 'y' * 5_000)
      expect(messages.last).to equal(calling)
    end
  end

  it 'feeds every dispatched tool into the PROGRESS ledger and appends the block to the transcript once, never rewriting it' do
    calls = []
    seen = []
    allow(described_class).to receive(:invoke_provider_chat) do |opts|
      calls << opts
      seen << opts[:messages].select { |m| m[:role].to_s == 'user' && m[:content].to_s.start_with?(PWN::AI::Agent::Progress::MARK) }.map { |m| m[:content] }
      if calls.length <= 9
        { role: 'assistant', content: '',
          tool_calls: [{ id: "call_#{calls.length}", type: 'function', function: { name: 'shell', arguments: JSON.generate(command: "printf page#{calls.length} # http://127.0.0.1/p#{calls.length}") } }] }
      else
        { role: 'assistant', content: 'The application exposes nine pages.' }
      end
    end
    @agent_cfg[:history_keep_tool_pairs] = 2
    described_class.run(request: 'List the pages of http://127.0.0.1', session_id: sid, system_role_content: 'fixture')
    blocks = seen.flatten
    expect(blocks).not_to be_empty
    # The transcript is append-only: the one notice the host appended (the
    # environment facts made it eligible after the first call) stays byte for
    # byte, counters are not re-sent, and nothing above the newest message
    # changes between hops.
    expect(blocks.uniq.length).to eq(1)
    expect(blocks.last).to include('shell×1', 'endpoints requested on http://127.0.0.1 (1 distinct; most repeated first): /p1', 'environment:')
    expect(seen.last.length).to eq(1)
    expect(calls.last[:messages].count { |m| m[:role].to_s == 'tool' }).to eq(9), 'no tool pair was dropped on the way'
    expect(calls.length).to eq(10), 'nine tool hops and one accepted final: shell work is host work, the final is not bounced'
    expect(PWN::AI::Agent::Progress.current).to be_nil
  end

  # At HEAD this request ran 199 hops: every final was bounced with
  # "not evidenced yet. unmet=" (no row), because a plain shell call was not
  # counted as host work and a row-less bounce never stopped. A read-only run
  # still draws the advisory nudge — once; the repeated answer stands.
  it 'bounces a row-less unsatisfied final once and accepts the repeated answer' do
    calls = []
    allow(described_class).to receive(:invoke_provider_chat) do |opts|
      calls << opts
      case calls.length
      when 1
        { role: 'assistant', content: '',
          tool_calls: [{ id: 'call_1', type: 'function', function: { name: 'artifact_grep', arguments: JSON.generate(handle: 'missing/handle', regex: 'pages') } }] }
      else
        { role: 'assistant', content: 'Nothing is known about those pages yet.' }
      end
    end
    result = described_class.run(request: 'Review what we know and summarize the console pages', session_id: sid, system_role_content: 'fixture')
    nudges = calls.last[:messages].select { |m| m[:role].to_s == 'user' && m[:content].to_s.include?('is not evidenced yet') }
    expect(nudges.length).to eq(1), 'the row-less nudge goes out once'
    expect(calls.length).to eq(3), 'read hop, bounced final, accepted final'
    expect(result).to include('Nothing is known about those pages yet.')
  end

  it 'logs the final text once on every exit path, without duplicating the accepted-final log' do
    logged = []
    allow(described_class).to receive(:debug_progress) { |opts| logged << opts[:msg].to_s }
    Thread.current[:pwn_final_text_logged] = nil
    notice = '[pwn-ai] incomplete: explicit request verification did not pass.'
    described_class.send(:debug_final_text!, text: notice, debug: true)
    described_class.send(:debug_final_text!, text: notice, debug: true)
    expect(logged).to eq(["final text:\n#{notice}"])
    described_class.send(:debug_final_text!, text: 'accepted', debug: true)
    expect(logged.last).to eq("final text:\naccepted")
    expect(logged.length).to eq(2)
    Thread.current[:pwn_final_text_logged] = nil
    src = File.read(described_class.method(:run).source_location.first)
    expect(src).to include('debug_final_text!(text: final, debug: options[:debug]) if final.is_a?(String)')
    expect(src).to include('Thread.current[:pwn_final_text_logged] = nil')
  end
end
