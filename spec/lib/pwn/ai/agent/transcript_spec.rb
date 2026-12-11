# frozen_string_literal: true

require 'spec_helper'
require 'json'
require 'tmpdir'
require 'fileutils'

# The provider message Array is an append-only transcript: a hop never
# rewrites what came before it, and when the window fills the oldest span is
# replaced by one summary while the newest groups stay verbatim.
describe PWN::AI::Agent::Transcript do
  include_context 'pwn tmp sandbox'

  let(:result) { PWN::AI::Agent::Result }

  before do
    @home = Dir.mktmpdir('pwn-transcript-home')
    allow(Dir).to receive(:home).and_return(@home)
    Thread.current[:pwn_session_id] = 'spec_session'
    described_class.reset!
    result.reset_budget!
    PWN::AI::Agent::Progress.reset!
  end

  after do
    described_class.reset!
    result.reset_budget!
    Thread.current[:pwn_session_id] = nil
    FileUtils.remove_entry(@home) if @home && Dir.exist?(@home)
  end

  def exchange(index, body: 'x' * 4_000)
    [
      { role: 'assistant', content: '', tool_calls: [{ id: "c#{index}", type: 'function', function: { name: 'shell', arguments: JSON.generate(command: "curl -s http://127.0.0.1/#{index}") } }] },
      { role: 'tool', tool_call_id: "c#{index}", name: 'shell', content: "result #{index} #{body}" }
    ]
  end

  def conversation(pairs, body: 'x' * 4_000)
    msgs = [{ role: 'system', content: 'sys ' * 50 }, { role: 'user', content: 'Exhaustively test http://127.0.0.1 and report.' }]
    pairs.times { |n| msgs.concat(exchange(n, body: body)) }
    msgs
  end

  # 32k window (ollama default), measured 3 chars/token: the budget is
  # 24 371 tokens and the free window about 43 000 chars; pretend the last
  # hop cost `tokens` with `chars` of messages.
  def measured!(tokens:, chars:, cpt: 3.0, fixed: 30_000)
    Thread.current[:pwn_context_budget] = { cpt: cpt, fixed: fixed, chars: chars, samples: 1, overflow: 0, tokens: tokens }
  end

  it 'leaves the Array byte-identical before every hop while the projected prompt is under budget' do
    messages = conversation(3, body: 'x' * 300)
    measured!(tokens: 12_000, chars: result.message_bytes(messages: messages))
    20.times do |n|
      before = Marshal.dump(messages)
      expect(described_class.prepare!(messages: messages, summarizer: ->(**) { raise 'never called' })).to be_nil
      expect(Marshal.dump(messages)).to eq(before)
      messages.concat(exchange(10 + n, body: 'y' * 300))
    end
    expect(described_class.current[:compactions]).to eq(0)
  end

  it 'projects the next prompt from the last measurement plus what was appended since' do
    messages = conversation(2)
    chars = result.message_bytes(messages: messages)
    measured!(tokens: 10_000, chars: chars, cpt: 4.0)
    messages.concat(exchange(2, body: 'y' * 4_000))
    appended = result.message_bytes(messages: messages) - chars
    expect(described_class.projected_tokens(messages: messages)).to eq(10_000 + (appended / 4.0).ceil)
    result.reset_budget!
    expect(described_class.projected_tokens(messages: messages)).to eq((result.message_bytes(messages: messages) / 2.5).ceil + described_class::SCHEMA_TOKENS_GUESS)
  end

  it 'compacts once when the projected prompt reaches the budget: one model-written summary, the newest groups verbatim, the span archived' do
    messages = conversation(12)
    chars = result.message_bytes(messages: messages)
    measured!(tokens: 24_000, chars: chars)
    messages.concat(exchange(12, body: 'z' * 3_000))
    original = Marshal.load(Marshal.dump(messages))
    seen = nil
    summarizer = lambda do |system:, user:|
      seen = { system: system, user: user }
      'SUMMARY: probed /0../12; auth endpoint at /api/auth/login; next: enumerate /api/admin.'
    end
    stats = described_class.prepare!(messages: messages, summarizer: summarizer, session_id: 'spec_session')
    expect(stats).to include(method: 'model')
    expect(stats[:reason]).to match(/projected \d+ >= #{result.budget_tokens}/)
    expect(seen[:system]).to include('continuation summary')
    expect(seen[:user]).to include('OPERATOR REQUEST', 'Exhaustively test http://127.0.0.1', 'CONVERSATION SPAN', 'curl -s http://127.0.0.1/0')

    expect(messages[0]).to eq(original[0])
    expect(messages[1]).to eq(original[1])
    summary = messages[2]
    expect(summary[:role]).to eq('user')
    expect(summary[:content]).to start_with(described_class::SUMMARY_MARK)
    expect(summary[:content]).to include('SUMMARY: probed /0../12')
    archive = summary[:content][/verbatim copy: (\S+)\)/, 1]
    expect(archive).to start_with(File.join(@home, '.pwn', 'artifacts', 'transcripts', 'spec_session'))
    expect(File.readlines(archive).length).to eq(stats[:evicted])
    expect(JSON.parse(File.readlines(archive).first)['role']).to eq('assistant')

    tail = messages[3..]
    expect(tail).to eq(original.last(tail.length)), 'the kept tail is the newest groups, byte for byte'
    expect(tail.first[:role]).to eq('assistant'), 'a cut never separates a tool result from its call'
    expect(tail.last[:content]).to include('result 12')
    expect(stats[:evicted] + tail.length + 3).to eq(original.length + 1)
    expect(described_class.current).to include(compactions: 1, last_reason: stats[:reason])

    # The next hop sees a prefix-stable Array again.
    measured!(tokens: 9_000, chars: result.message_bytes(messages: messages))
    before = Marshal.dump(messages)
    expect(described_class.prepare!(messages: messages, summarizer: summarizer)).to be_nil
    expect(Marshal.dump(messages)).to eq(before)
  end

  it 'folds deterministically when the summary hop fails or returns nothing, keeping the previous summary' do
    messages = conversation(10)
    measured!(tokens: 24_500, chars: result.message_bytes(messages: messages))
    stats = described_class.compact!(messages: messages, summarizer: ->(**) { raise 'engine down' }, reason: 'spec')
    expect(stats[:method]).to eq('fold')
    first = messages[2][:content]
    expect(first).to include('called shell(', 'result 0')
    expect(messages.count { |m| described_class.summary_message?(msg: m) }).to eq(1)

    messages.concat(exchange(20))
    measured!(tokens: 24_500, chars: result.message_bytes(messages: messages))
    stats = described_class.compact!(messages: messages, summarizer: ->(**) { '' }, reason: 'spec', tail_share: 0.05)
    expect(stats[:method]).to eq('fold')
    expect(messages.count { |m| described_class.summary_message?(msg: m) }).to eq(1)
    expect(messages[2][:content]).to include('Earlier summary:')
  end

  it 'compacts after the provider reported an overflowing hop even when the projection looks fine' do
    messages = conversation(6)
    measured!(tokens: 5_000, chars: result.message_bytes(messages: messages))
    Thread.current[:pwn_context_budget][:overflow] = 1
    expect(described_class.compaction_reason(messages: messages)).to eq('overflow')
    expect(described_class.compaction_reason(messages: messages)).to be_nil, 'one overflow triggers one compaction'
  end

  it 'does nothing when the engine window is unknown or there is only the newest group' do
    PWN::Config::Env[:ai][:active] = :someengine
    messages = conversation(10)
    expect(described_class.compaction_reason(messages: messages)).to be_nil
    PWN::Config::Env[:ai][:active] = :ollama
    short = conversation(1)
    measured!(tokens: 30_000, chars: result.message_bytes(messages: short))
    expect(described_class.compact!(messages: short, reason: 'spec')).to be_nil
    expect(short.length).to eq(4)
    expect(described_class.compact!(messages: short, reason: 'spec', force: true)).to include(evicted: 2, kept: 0)
    expect(short.last[:content]).to start_with(described_class::SUMMARY_MARK)
  end

  it 'carries the host ledger into the summary message' do
    PWN::AI::Agent::Progress.begin!(request: 'Exhaustively test http://127.0.0.1 and report.')
    3.times { |n| PWN::AI::Agent::Progress.note!(name: 'shell', args: { command: "curl -s http://127.0.0.1/#{n}" }, result: '{"success":true}') }
    messages = conversation(8)
    measured!(tokens: 24_500, chars: result.message_bytes(messages: messages))
    described_class.compact!(messages: messages, summarizer: ->(**) { 'summary text' }, reason: 'spec')
    expect(messages[2][:content]).to include('summary text', PWN::AI::Agent::Progress::MARK)
  end
end
