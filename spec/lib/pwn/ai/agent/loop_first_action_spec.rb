# frozen_string_literal: true

require 'spec_helper'

# Time to first action: one planning hop carries the English task list and
# the tool outline, and a display-only action gets one chance to come back
# as native tool_calls instead of ending the mission.
describe PWN::AI::Agent::Loop, 'time to first action' do
  include_context 'pwn tmp sandbox'

  let(:sid) { PWN::AI::Sessions.create(title: 'fixture')[:id] }
  let(:request) { 'Scan lab.test for exposed services and list them' }
  let(:answer) { 'lab.test exposes 22/tcp ssh and 80/tcp http.' }
  let(:contract) { { root: @tmp, requirements: [request], checks: [{ kind: :answer, requirement: request, expected: answer }] } }
  let(:tool_call) { { role: 'assistant', content: '', tool_calls: [{ id: 'call_1', type: 'function', function: { name: 'shell', arguments: JSON.generate(command: 'printf lemon') } }] } }

  before do
    allow(Dir).to receive(:home).and_return(@tmp)
    stub_const('PWN::AI::Agent::Metrics::MISSION_FILE', File.join(@tmp, 'mission_metrics.jsonl'))
    allow(described_class).to receive(:should_auto_introspect?).and_return(false)
    allow(PWN::AI::Agent::Registry).to receive(:rank).and_return([])
    @agent_cfg.merge!(task_summary_llm: true, auto_introspect: false)
    Thread.current[:pwn_mission_counters] = nil
  end

  after { Thread.current[:pwn_mission_counters] = nil }

  describe '.split_plan_tasks' do
    it 'separates the English TASKS section from the CALLS outline and rejects a section without tasks' do
      text = "TASKS:\n1. Enumerate the open services on lab.test.\n2. Write every service into report.md.\nCALLS:\n1. shell nmap -sV lab.test\n2. file_write report.md"
      tasks, rest = described_class.send(:split_plan_tasks, text: text)
      expect(tasks).to eq("1. Enumerate the open services on lab.test.\n2. Write every service into report.md.")
      expect(rest).to eq("1. shell nmap -sV lab.test\n2. file_write report.md")
      expect(described_class.send(:split_plan_tasks, text: "TASKS:\nnothing numbered\nCALLS:\n1. shell ls")).to eq([nil, "TASKS:\nnothing numbered\nCALLS:\n1. shell ls"])
      expect(described_class.send(:split_plan_tasks, text: "1. shell ls\n2. shell cat")).to eq([nil, "1. shell ls\n2. shell cat"])
    end
  end

  it 'spends one provider hop on planning: the TASKS section feeds the task summary, no separate decompose call' do
    @agent_cfg[:plan_first] = true
    prompts = []
    events = []
    expect(PWN::AI::Agent::TaskSummarizer).not_to receive(:chat_for_plan)
    allow(described_class).to receive(:invoke_provider_chat) do |opts|
      prompts << opts
      case prompts.length
      when 1
        { role: 'assistant', content: "TASKS:\n1. Enumerate the exposed services on lab.test.\n2. List every exposed service with its port in the answer.\nCALLS:\n1. shell nmap -sV lab.test\n2. answer" }
      when 2 then tool_call
      else { role: 'assistant', content: answer }
      end
    end
    described_class.run(request: request, session_id: sid, system_role_content: 'fixture', verification_contract: contract,
                        on_tool: ->(kind, text, extra) { events << [kind, text.to_s, extra] })
    plan_hop = prompts.first
    expect(plan_hop[:tools]).to be_nil
    expect(plan_hop[:messages].last[:content]).to start_with(described_class::PLAN_TASKS_PREAMBLE)
    expect(prompts[1][:tools]).not_to be_empty
    expect(prompts.count { |p| p[:tools].nil? }).to eq(1)
    plan_line = events.map { |e| e[1] }.find { |text| text.include?('Enumerate the exposed services') }
    expect(plan_line).to include('List every exposed service')
    expect(plan_line).not_to include('nmap -sV')
  end

  it 'bounces a display-only pending action once so the model can re-issue it as native tool_calls' do
    @agent_cfg[:plan_first] = false
    calls = []
    allow(described_class).to receive(:invoke_provider_chat) do |opts|
      calls << opts
      case calls.length
      when 1
        hook = Thread.current[:pwn_stream_preview]
        raise 'stream preview hook missing' unless hook.respond_to?(:call)

        hook.call('Fixture', "I will run the scan now:\n```\nnmap -sV lab.test\n```", true)
      when 2 then tool_call
      else { role: 'assistant', content: answer }
      end
    end
    out = described_class.run(request: request, session_id: sid, system_role_content: 'fixture', verification_contract: contract)
    expect(out).to include(answer)
    expect(out).not_to include('An action from this reply was not processed')
    nudge = calls[1][:messages].last
    expect(nudge[:role]).to eq('user')
    expect(nudge[:content]).to include('could not run', 'NATIVE tool_calls', 'Scan lab.test')
    expect(calls[1][:messages].map { |m| m[:content].to_s }.join).not_to include('I will run the scan now')
  end

  it 'still ends the turn on a second display-only action and never bounces when no tools are offered' do
    @agent_cfg[:plan_first] = false
    calls = 0
    allow(described_class).to receive(:invoke_provider_chat) do
      calls += 1
      Thread.current[:pwn_stream_preview].call('Fixture', 'display only', true)
    end
    out = described_class.run(request: request, session_id: sid, system_role_content: 'fixture')
    expect(calls).to eq(2)
    expect(out).to include('display only')

    calls = 0
    allow(described_class).to receive(:invoke_provider_chat) do |opts|
      calls += 1
      expect([*opts[:tools], *opts[:server_tools]]).to be_empty
      Thread.current[:pwn_stream_preview].call('Fixture', 'display only', true)
    end
    out = described_class.run(request: 'What is the fixture answer?', session_id: sid, system_role_content: 'fixture')
    expect(calls).to eq(1)
    expect(out).to include('display only')
  end
end
