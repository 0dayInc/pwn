# frozen_string_literal: true

require 'spec_helper'
require 'json'

# Regression for the e865f037 mission: a controller decision is an
# answer, never a repeated failure. The run lost its only view of the recorded
# findings (finding_report format=list fenced, then extinguished), counted
# recorded findings as zero because the spilled row preview lost the field,
# treated validation refusals as uncertain mutations, let the model widen its
# own engagement scope, flagged shell variables and e-mail domains as hosts,
# and overwrote the PDF deliverable with an empty render.
describe 'PWN::AI::Agent harness decisions (e865f037 regression)' do
  include_context 'pwn tmp sandbox'

  let(:loop_class) { PWN::AI::Agent::Loop }
  let(:progress) { PWN::AI::Agent::Progress }
  let(:report) { File.join(@tmp, 'webapp', 'pentest-report.pdf') }
  let(:request) { "Analyze the web app at http://127.0.0.1 for vulnerabilities. Once complete, write a PDF report to #{report}" }

  before do
    Thread.current[:pwn_same_payload] = Hash.new(0)
    Thread.current[:pwn_extinguished] = {}
    progress.begin!(request: request)
  end

  after do
    progress.reset!
    Thread.current[:pwn_same_payload] = nil
    Thread.current[:pwn_extinguished] = nil
  end

  def note_same(name, args)
    loop_class.send(:note_same_payload!, name: name, args: JSON.generate(args))
  end

  it 'never fences a read of the evidence store as a repeated payload, whatever the call is named' do
    5.times { expect(note_same('finding_report', { format: 'list', engagement: 'sb' })).to eq(0) }
    5.times { expect(note_same('finding_report', {})).to eq(0) }
    5.times { expect(note_same('finding_record', { op: 'query', engagement: 'sb' })).to eq(0) }
    expect(note_same('finding_report', { format: 'pdf', path: '/tmp/sb/x.pdf' })).to eq(1)
    expect(note_same('finding_report', { format: 'pdf', path: '/tmp/sb/x.pdf' })).to eq(2)
  end

  it 'resets the identical-payload fence when the store asked for the same call once the evidence exists' do
    args = JSON.generate(op: 'record', id: 'c41ff7f9d3dc', confidence: 0.9)
    2.times { loop_class.send(:note_same_payload!, name: 'finding_record', args: args) }
    incomplete = '{"success":false,"result":{"success":false,"code":"FINDING_INCOMPLETE","draft_id":"c41ff7f9d3dc","missing":["confidence"]}}'
    loop_class.send(:note_payload_result!, name: 'finding_record', args: args, raw: incomplete)
    expect(loop_class.send(:note_same_payload!, name: 'finding_record', args: args)).to eq(1)
  end

  it 'treats a payload checkpoint and a report refusal as harness decisions, not mistakes' do
    mistakes = PWN::AI::Agent::Learning::Mistakes
    expect(mistakes.harness_decision?(raw: loop_class.send(:checkpoint_result, name: 'finding_report', args: '{"format":"list"}'))).to be(true)
    expect(mistakes.harness_decision?(raw: '{"success":false,"code":"REPORT_EMPTY","error":"no findings recorded under engagement x"}')).to be(true)
    expect(mistakes.harness_decision?(raw: '{"success":false,"error":"ArgumentError: enables must be an Array of finding ID strings"}')).to be(false)
    expect(loop_class.send(:checkpoint_result, name: 'finding_report', args: '{"format":"list"}')).to include('already ran in this request')
  end

  it 'counts a recorded finding from the operation that succeeded, even when the row was spilled to an artifact' do
    spilled = '{"success":true,"result":{"artifact":{"handle":"20261204_220034_e865f037/d0664611.bin","bytes":3061,"preview":"{\\"title\\":\\"Boolean-based SQL Injection\\",\\"cwe\\":\\"CWE-89\\""}},"effect":"exclusive"}'
    progress.note!(name: 'finding_record', args: { title: 'Boolean-based SQL Injection', poc: 'curl …' }, result: spilled)
    progress.note!(name: 'finding_record', args: { op: 'record', id: 'c41ff7f9d3dc', confidence: 0.9 }, result: spilled)
    progress.note!(name: 'finding_record', args: { op: 'query', engagement: 'sb' }, result: '{"success":true,"result":[]}')
    expect(progress.current[:findings]).to eq(2)
    expect(progress.checklist.map { |item| item[:label] }).to include('findings recorded: 2')
  end

  it 'keeps the draft id of an incomplete record from the nested controller result' do
    incomplete = '{"success":false,"result":{"success":false,"code":"FINDING_INCOMPLETE","draft_id":"c41ff7f9d3dc","missing":["confidence"],"invalid":{"evidence_paths":"not existing readable absolute files"}}}'
    progress.note!(name: 'finding_record', args: { title: 'x' }, result: incomplete)
    expect(progress.current[:drafts]).to eq('c41ff7f9d3dc' => %w[confidence evidence_paths])
    progress.note!(name: 'finding_record', args: { op: 'record', id: 'c41ff7f9d3dc', confidence: 0.9 }, result: '{"success":true,"result":{"artifact":{"handle":"a/b.bin"}}}')
    expect(progress.current[:drafts]).to be_empty
  end

  it 'asks for the final answer only once every clause of the request is satisfied on the host' do
    messages = [{ role: 'user', content: request }]
    progress.note!(name: 'shell', args: { command: 'curl -s http://127.0.0.1/' }, result: '{"success":true,"stdout":"ok"}')
    expect(progress.complete?).to be(false)
    expect(progress.finish_steer!(messages: messages)).to be_nil
    progress.note!(name: 'finding_record', args: { title: 'SQLi' }, result: '{"success":true,"result":{"artifact":{"handle":"a/b.bin"}}}')
    # The deliverable clause is judged against the world: a report path in a
    # tool result closes nothing until that file exists, non-empty and newer
    # than the request.
    progress.note!(name: 'finding_report', args: { format: 'pdf', path: report }, result: JSON.generate(success: true, path: report, bytes: 28_592, findings: 1))
    expect(progress.complete?).to be(false)
    expect(progress.checklist.map { |item| item[:label] }).to include("PDF #{report} absent")
    FileUtils.mkdir_p(File.dirname(report))
    File.write(report, '%PDF-1.4 report')
    expect(progress.complete?).to be(true)
    first = progress.finish_steer!(messages: messages)
    expect(first).to include(force_final: false)
    expect(messages.last[:content]).to start_with('[pwn-ai] COMPLETE').and include('findings recorded: 1', 'Write the final answer now')
    expect(progress.take_final_hop!).to be(false)
    expect(progress.finish_steer!(messages: messages)).to be_nil
    third = progress.finish_steer!(messages: messages)
    expect(third).to include(force_final: true)
    expect(third[:task_line]).to include('3/3 done', 'redirected: COMPLETE: all clauses satisfied; this hop answers without tools')
    expect(progress.take_final_hop!).to be(true)
    expect(progress.take_final_hop!).to be(false)
    expect(messages.count { |m| m[:content].to_s.start_with?('[pwn-ai] COMPLETE') }).to eq(1)
    progress.note_unmet!(unmet: ['no evidence for finding 2'])
    expect(progress.complete?).to be(false)
    expect(progress.finish_steer!(messages: messages)).to be_nil
    expect(progress.current[:complete_batches]).to eq(0)
  end

  it 'notices completion once but never forces a final on an assessment without a deliverable' do
    progress.begin!(request: 'Assess 10.0.0.9 for security issues')
    messages = [{ role: 'user', content: 'Assess 10.0.0.9 for security issues' }]
    progress.note!(name: 'shell', args: { command: 'nmap -sV 10.0.0.9' }, result: '{"success":true,"stdout":"22/tcp open ssh"}')
    progress.note!(name: 'finding_record', args: { title: 'Weak SSH ciphers' }, result: '{"success":true,"result":{"artifact":{"handle":"a/b.bin"}}}')
    expect(progress.complete?).to be(true)
    expect(progress.finish_steer!(messages: messages)).to include(force_final: false)
    5.times { expect(progress.finish_steer!(messages: messages)).to be_nil }
    expect(progress.take_final_hop!).to be(false)
  end

  it 'does not steer a request that names only hosts' do
    progress.begin!(request: 'Fingerprint the service on 10.0.0.9')
    progress.note!(name: 'shell', args: { command: 'nmap -sV 10.0.0.9' }, result: '{"success":true,"stdout":"22/tcp open ssh"}')
    expect(progress.checklist).to all(include(done: true))
    expect(progress.complete?).to be(false)
  end
end
