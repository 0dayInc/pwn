# frozen_string_literal: true

require 'spec_helper'
require 'rest-client'

# One provider refusal of the payload (x.ai answers a safety refusal as HTTP
# 403 permission-denied) used to end the mission with a fixed sentence. The
# loop now shrinks the conversation, tells the model, and keeps going; when
# two recoveries fail the mission ends with the provider's own words.
describe PWN::AI::Agent::Loop, 'provider payload refusal' do
  include_context 'pwn tmp sandbox'

  let(:sid) { PWN::AI::Sessions.create(title: 'fixture')[:id] }
  let(:request) { 'Scan lab.test for exposed services and list them' }
  let(:answer) { 'lab.test exposes 22/tcp ssh and 80/tcp http.' }
  let(:contract) { { root: @tmp, requirements: [request], checks: [{ kind: :answer, requirement: request, expected: answer }] } }
  let(:refusal_body) { '{"code":"permission-denied","error":"I\'m sorry, I can\'t help with that request."}' }

  def refusal
    response = instance_double(RestClient::Response, code: 403, body: refusal_body, headers: { content_type: 'application/json', cf_ray: 'a1b2-SLC' })
    PWN::AI::Providers::Grok::AccessDenied.new(response).explain(effort: 'high', model: 'grok-fixture')
  end

  def tool_call(index)
    { role: 'assistant', content: '', tool_calls: [{ id: "call_#{index}", type: 'function', function: { name: 'shell', arguments: JSON.generate(command: "printf fixture-#{index}") } }] }
  end

  before do
    allow(Dir).to receive(:home).and_return(@tmp)
    stub_const('PWN::AI::Agent::Metrics::MISSION_FILE', File.join(@tmp, 'mission_metrics.jsonl'))
    allow(described_class).to receive(:should_auto_introspect?).and_return(false)
    allow(PWN::AI::Agent::Registry).to receive(:rank).and_return([])
    @agent_cfg.merge!(plan_first: false, auto_introspect: false)
    Thread.current[:pwn_mission_counters] = nil
  end

  after { Thread.current[:pwn_mission_counters] = nil }

  it 'shrinks the conversation after a 403 payload refusal, tells the model why, and finishes the mission' do
    hops = []
    allow(described_class).to receive(:invoke_provider_chat) do |opts|
      hops << opts[:messages].map { |m| { role: m[:role].to_s, content: m[:content].to_s } }
      case hops.length
      when 1..4 then tool_call(hops.length)
      when 5 then raise refusal
      else { role: 'assistant', content: answer }
      end
    end
    row = nil
    out = described_class.run(request: request, session_id: sid, system_role_content: 'fixture', verification_contract: contract, on_outcome: ->(result) { row = result })
    expect(out).to include(answer)
    expect(hops.length).to eq(6)
    # The recovered denial leaves no provider block behind in the accounting.
    expect(row).to include(status: 'complete')
    expect(row[:stage]).not_to eq('provider')
    refused = hops[4]
    retried = hops[5]
    expect(refused.count { |m| m[:role] == 'tool' }).to eq(4)
    expect(retried.count { |m| m[:role] == 'tool' }).to eq(3)
    notice = retried.reverse.find { |m| m[:role] == 'user' && m[:content].start_with?('[pwn-ai] The provider rejected') }
    expect(notice[:content]).to include('HTTP 403 policy', "permission-denied: I'm sorry, I can't help with that request.", 'Continue the original request')
    expect(retried.first[:role]).to eq('system')
    expect(retried.map { |m| m[:content] }.join).to include(request)
  end

  it 'ends with the provider words as a harness decision once two recoveries also draw a refusal' do
    hops = 0
    allow(described_class).to receive(:invoke_provider_chat) do
      hops += 1
      raise refusal
    end
    row = nil
    out = described_class.run(request: request, session_id: sid, system_role_content: 'fixture', on_outcome: ->(result) { row = result })
    expect(hops).to eq(3)
    expect(out).to include('[pwn-ai] provider refused the request payload (HTTP 403 policy) 3 times', "Provider said: permission-denied: I'm sorry, I can't help with that request.", '/model')
    expect(row).to include(status: 'blocked', stage: 'provider')
  end

  it 'still raises denials no amount of context shrinking can change' do
    hops = 0
    allow(described_class).to receive(:invoke_provider_chat) do
      hops += 1
      raise 'Anthropic API Error: HTTP 401 (credentials). Check ai.anthropic.key and its workspace permissions.'
    end
    row = nil
    expect { described_class.run(request: request, session_id: sid, system_role_content: 'fixture', on_outcome: ->(result) { row = result }) }.to raise_error(RuntimeError, /HTTP 401 \(credentials\)/)
    expect(hops).to eq(1)
    expect(row).to include(status: 'blocked', stage: 'provider')
  end
end
