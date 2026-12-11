# frozen_string_literal: true

require 'spec_helper'

RSpec.describe PWN::AI::Agent::RequestRuntime, 'tool result key parity' do
  include_context 'pwn tmp sandbox'

  before do
    allow(Dir).to receive(:home).and_return(@tmp)
  end

  after do
    Thread.current[:pwn_request_runtime] = nil
    Thread.current[:pwn_artifact_contract] = nil
  end

  [
    [{ ok: false }, 'uncertain'],
    [{ 'ok' => false }, 'uncertain'],
    [{ exit: 7, stdout: '' }, 'failed'],
    [{ 'exit' => 7, 'stdout' => '' }, 'failed'],
    # The controller's own refusals are returned before any store is touched:
    # a definitive outcome, so the same payload may run again once fixed.
    [{ success: false, code: 'FINDING_INCOMPLETE', draft_id: 'c41ff7f9d3dc', missing: ['confidence'] }, 'failed'],
    [{ 'success' => false, 'result' => { 'code' => 'SCOPE_DENY', 'error' => 'out_of_scope: evil.com' } }, 'failed'],
    [{ success: false, checkpoint: true, error: 'checkpoint: identical payload' }, 'failed']
  ].each_with_index do |(result, state), index|
    it "preserves failure and withholds artifact credit for result variant #{index}" do
      path = File.join(@tmp, 'partial.txt')
      runtime = described_class.new(request: "Write #{path}", session_id: 'key-parity', artifact_root: @tmp, trace: false)
      Thread.current[:pwn_request_runtime] = runtime
      Thread.current[:pwn_artifact_contract] = runtime.contract
      call = { name: 'fixture', args: { path: path }, effect: :write, action_id: 'first' }
      returned = runtime.execute_tool(call) do
        File.write(path, 'partial effect')
        result
      end

      expect(returned).to eq(result)
      expect(runtime.events.last[:state]).to eq(state)
      expect(runtime.observations).to be_empty
      if state == 'uncertain'
        denied = runtime.execute_tool(call) { raise 'must not replay an uncertain mutation' }
        expect(denied).to include(error: 'uncertain_side_effect')
      else
        replayed = runtime.execute_tool(call) { { exit: 0, stdout: 'fixed' } }
        expect(replayed).to eq(exit: 0, stdout: 'fixed')
      end
    end
  end

  it 'records an argument-validation refusal raised by a store handler as failed, not uncertain' do
    runtime = described_class.new(request: 'Record the finding', session_id: 'key-parity', artifact_root: @tmp, trace: false)
    Thread.current[:pwn_request_runtime] = runtime
    call = { name: 'finding_record', args: { op: 'link', id: '851024b4e485' }, effect: :store, action_id: 'link-1' }
    expect { runtime.execute_tool(call) { raise ArgumentError, 'enables must be an Array of finding ID strings' } }.to raise_error(ArgumentError)
    expect(runtime.events.last[:state]).to eq('failed')
    replayed = runtime.execute_tool(call) { { success: true, linked: true } }
    expect(replayed).to eq(success: true, linked: true)
  end

  # A mission ended "blocked: Uncertain side effect: mistakes_resolve …;
  # learning_note_outcome …" after both bookkeeping handlers had answered
  # with a plain failure envelope (the sandbox denied their lock files). A
  # store handler's own failure is a definitive outcome: nothing was committed,
  # the payload may run again, and the final answer must not be withheld.
  it 'records a failure envelope returned by a store handler as failed, not uncertain' do
    runtime = described_class.new(request: 'Note the outcome', session_id: 'key-parity', artifact_root: @tmp, trace: false)
    Thread.current[:pwn_request_runtime] = runtime
    call = { name: 'learning_note_outcome', args: { task: 'drive the console', success: true }, effect: :store, action_id: 'note-1' }
    denied = { success: false, error: 'repository protection: Errno::EACCES: Permission denied @ rb_sysopen - /tmp/x/.learning-write.lock' }
    expect(runtime.execute_tool(call) { denied }).to eq(denied)
    expect(runtime.events.last[:state]).to eq('failed')
    expect(runtime.unmet).not_to include('uncertain_side_effect')
    replayed = runtime.execute_tool(call) { { success: true, noted: true } }
    expect(replayed).to eq(success: true, noted: true)
    timeout = { success: false, error: 'timeout after 30s' }
    expect(runtime.execute_tool(call.merge(action_id: 'note-2', args: { task: 'other', success: false })) { timeout }).to eq(timeout)
    expect(runtime.events.last[:state]).to eq('uncertain'), 'a timeout still may have applied'
  end
end
