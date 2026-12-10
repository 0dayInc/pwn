# frozen_string_literal: true

require 'spec_helper'

# progress_note is the model's pen on the host-owned PROGRESS ledger: a
# strategy, a milestone with evidence the ledger can check, a fact, a
# blocker. The handler returns what the host accepted so the model sees a
# milestone it could not evidence come back as a claim.
describe 'PWN::AI::Agent::Tools progress_note' do
  include_context 'pwn tmp sandbox'

  before(:all) do
    PWN::AI::Agent::Registry.discover(force: true)
    load '/opt/pwn/lib/pwn/ai/agent/tools/progress_note.rb'
  end

  let(:entry) { PWN::AI::Agent::Registry.lookup(name: 'progress_note') }
  let(:ok) { JSON.generate(success: true, result: { stdout: '', stderr: '', exit_code: 0 }) }

  after { PWN::AI::Agent::Progress.reset! }

  it 'is a core tool with a store effect and a schema that names its four ops' do
    expect(entry).not_to be_nil
    expect(PWN::AI::Agent::Registry::CORE_TOOLS).to include('progress_note')
    expect(PWN::AI::Agent::Dispatch::STORE_TOOLS).to include('progress_note')
    expect(entry.schema.dig(:parameters, :properties, :op, :enum)).to eq(%w[strategy milestone fact blocker])
    expect(entry.schema.dig(:parameters, :required)).to eq(%w[op text])
  end

  it 'writes meaning rows onto the active ledger and reports a milestone without ledger evidence as a claim' do
    PWN::AI::Agent::Progress.begin!(request: 'deploy the agent to host `node-a` and keep it running', session_id: 'tool-spec')
    PWN::AI::Agent::Progress.note!(name: 'shell', args: { command: 'scp /opt/work/agent.py ops@node-a:/opt/app/agent.py' }, result: ok)
    out = entry.handler.call(op: 'strategy', text: 'copy the agent over scp, start it under nohup, verify with a process list')
    expect(out[:strategy]).to eq('copy the agent over scp, start it under nohup, verify with a process list')
    out = entry.handler.call('op' => 'milestone', 'text' => 'agent deployed', 'evidence' => '/opt/app/agent.py')
    expect(out[:milestones]).to eq(['agent deployed'])
    expect(out).not_to have_key(:note)
    out = entry.handler.call(op: 'milestone', text: 'agent finished its run', evidence: 'the log said so')
    expect(out[:milestones].last).to start_with('agent finished its run (claimed: evidence "the log said so" is not on the ledger)')
    expect(out[:note]).to include('counts once its evidence names a host, file, process or endpoint')
    entry.handler.call(op: 'fact', text: 'the agent needs DISPLAY=:0')
    out = entry.handler.call(op: 'blocker', text: 'no framebuffer access')
    expect(out[:facts]).to eq(['the agent needs DISPLAY=:0'])
    expect(out[:blockers]).to eq(['no framebuffer access'])
    out = entry.handler.call(op: 'blocker', text: 'no framebuffer access', resolved: true)
    expect(out[:blockers]).to eq([])
    expect(PWN::AI::Agent::Progress.block).to include('- strategy (set at call 1):', '- milestones: agent deployed · agent finished its run (claimed, no evidence on this ledger)')
  end

  it 'refuses outside a mission and on an unknown op' do
    expect { entry.handler.call(op: 'fact', text: 'x') }.to raise_error(ArgumentError, /no mission ledger/)
    PWN::AI::Agent::Progress.begin!(request: 'anything', session_id: 'tool-spec')
    expect { entry.handler.call(op: 'wish', text: 'x') }.to raise_error(ArgumentError, /strategy, milestone, fact or blocker/)
  end
end
