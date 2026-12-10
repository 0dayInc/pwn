# frozen_string_literal: true

require 'spec_helper'

# A run that has done work and loses its engine ends with the host's
# handoff — what was done, where it left things, how to resume — on the
# session and as the reply, instead of a stack trace and final_chars=0. A
# harness defect still raises, after the handoff is saved. A request with
# the structure of work is :act however it is phrased.
describe PWN::AI::Agent::Loop, 'handoff and intent' do
  include_context 'pwn tmp sandbox'

  let(:sid) { PWN::AI::Sessions.create(title: 'fixture')[:id] }
  let(:request) { 'Log in to host `node-a` as ops over ssh with key auth, start the agent at /opt/app/agent.py and keep it running until it reports done.' }
  let(:tool_call) { { role: 'assistant', content: '', tool_calls: [{ id: 'call_1', type: 'function', function: { name: 'shell', arguments: JSON.generate(command: 'printf lemon') } }] } }
  let(:oauth_error) { Class.new(StandardError) { def self.name = 'PWN::AI::Providers::Fixture::OAuthError' } }

  before do
    allow(Dir).to receive(:home).and_return(@tmp)
    stub_const('PWN::AI::Agent::Metrics::MISSION_FILE', File.join(@tmp, 'mission_metrics.jsonl'))
    allow(described_class).to receive(:should_auto_introspect?).and_return(false)
    allow(PWN::AI::Agent::Registry).to receive(:rank).and_return([])
    @agent_cfg.merge!(task_summary_llm: false, auto_introspect: false, plan_first: false)
  end

  it 'classifies a how-to question as howto and a phrased act with a concrete target as act' do
    expect(described_class.request_intent(request: 'how do I forward a port over ssh?')).to eq(:howto)
    expect(described_class.request_intent(request: request)).to eq(:act)
    expect(described_class.request_intent(request: "Use ssh to reach ops@node-a, then play the title at /opt/roms/game.zip and show me how far you get; keep going until it's finished.")).to eq(:act)
  end

  it 'returns the handoff when the provider dies after tool work, and saves it as a notice row the next request can recall' do
    hops = 0
    allow(described_class).to receive(:invoke_provider_chat) do
      hops += 1
      raise oauth_error, 'Invalid OAuth refresh response (HTTP 400).' if hops > 1

      tool_call
    end
    text = described_class.run(request: request, session_id: sid, system_role_content: 'fixture')
    expect(text).to start_with(PWN::AI::Agent::Progress::HANDOFF_MARK)
    expect(text).to include('OAuthError: Invalid OAuth refresh response (HTTP 400).', "request: #{request}", 'work done: 1 tool calls', 'resume: say "continue" in this session')
    rows = PWN::AI::Sessions.load(session_id: sid)
    notice = rows.find { |row| row[:role].to_s == 'notice' }
    expect(notice[:content]).to eq(text)
    hits = PWN::AI::Sessions.recall(query: 'handoff ended without a final answer', include_current: true, session_id: sid)
    expect(Array(hits).map { |hit| hit[:role] }).to include('notice')
  end

  it 'still raises a harness defect after the handoff is on the session, and raises nothing special before any work' do
    hops = 0
    allow(described_class).to receive(:invoke_provider_chat) do
      hops += 1
      raise NoMethodError, "undefined method 'x' for nil" if hops > 1

      tool_call
    end
    expect { described_class.run(request: request, session_id: sid, system_role_content: 'fixture') }.to raise_error(NoMethodError)
    notice = PWN::AI::Sessions.load(session_id: sid).find { |row| row[:role].to_s == 'notice' }
    expect(notice[:content]).to include(PWN::AI::Agent::Progress::HANDOFF_MARK, 'NoMethodError')

    other = PWN::AI::Sessions.create(title: 'fixture 2')[:id]
    allow(described_class).to receive(:invoke_provider_chat).and_raise(oauth_error, 'Invalid OAuth refresh response (HTTP 400).')
    expect { described_class.run(request: request, session_id: other, system_role_content: 'fixture') }.to raise_error(oauth_error)
    expect(PWN::AI::Sessions.load(session_id: other).none? { |row| row[:role].to_s == 'notice' }).to be(true)
  end

  it 'states the environment to the ledger at the start of a run and exposes progress_note to the model' do
    prompts = []
    allow(described_class).to receive(:invoke_provider_chat) do |opts|
      prompts << opts
      raise oauth_error, 'engine gone (HTTP 401).' if prompts.length > 2

      tool_call
    end
    described_class.run(request: request, session_id: sid, system_role_content: 'fixture')
    hop = prompts[1]
    expect(hop[:tools].map { |t| t.dig(:function, :name) || t[:name] }).to include('progress_note')
    progress = hop[:messages].map { |m| m[:content].to_s }.find { |c| c.start_with?(PWN::AI::Agent::Progress::MARK) }
    expect(progress).to include('- environment:', 'default shell deadline')
  end
end
