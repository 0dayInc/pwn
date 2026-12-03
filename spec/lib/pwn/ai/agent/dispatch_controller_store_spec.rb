# frozen_string_literal: true

require 'spec_helper'
require 'json'

# Evidence stores are controller persistence: the sandbox keeps them out of
# every tool grant, so their handlers must run on the controller, and a
# sandbox denial must not be remembered as a host permission problem.
describe PWN::AI::Agent::Dispatch, 'controller-side evidence stores' do
  include_context 'pwn tmp sandbox'

  let(:runtime_options) { { request: 'Open the engagement', session_id: 'stores', request_id: 'stores', artifact_root: File.join(@tmp, 'requests'), trace: false, retrieve: false } }
  let(:runtime) { PWN::AI::Agent::RequestRuntime.new(runtime_options) }

  around do |example|
    previous = Thread.current[:pwn_request_runtime]
    example.run
  ensure
    Thread.current[:pwn_request_runtime] = previous
  end

  before do
    allow(Dir).to receive(:home).and_return(@tmp)
    stub_const('PWN::Engagement::ROOT', File.join(@tmp, '.pwn', 'engagements'))
    stub_const('PWN::Engagement::ACTIVE_FILE', File.join(@tmp, '.pwn', 'engagements', 'active'))
    stub_const('PWN::Triage::Findings::FILE', File.join(@tmp, '.pwn', 'findings.jsonl'))
    PWN::AI::Agent::Registry.discover
    Thread.current[:pwn_request_runtime] = runtime
  end

  def dispatch(name, args)
    call = { id: "#{name}-1", function: { name: name, arguments: args } }
    JSON.parse(described_class.call(tool_call: call), symbolize_names: true)
  end

  it 'names the evidence-store tools and no tool that writes an operator path' do
    expect(described_class::CONTROLLER_STORE_TOOLS).to include('engagement_open', 'engagement_close', 'finding_record', 'chain_score')
    expect(described_class::CONTROLLER_STORE_TOOLS).not_to include('finding_report', 'shell', 'pwn_eval')
    expect(described_class.controller_store_tool?(name: 'finding_record')).to be(true)
    expect(described_class.controller_store_tool?(name: 'finding_report')).to be(false)
  end

  it 'runs engagement_open and finding_record on the controller, never inside Sandbox.protect_call' do
    expect(PWN::AI::Sandbox).not_to receive(:protect_call)
    opened = dispatch('engagement_open', { name: 'securebank-pentest', scope: ['127.0.0.1'] })
    expect(opened[:success]).to be(true), opened.inspect
    expect(Dir.glob(File.join(PWN::Engagement::ROOT, '*')).map { |f| File.basename(f) }).to include(a_string_matching(/securebank-pentest/))
    expect(runtime.events.last).to include(phase: 'end', state: 'completed', action_id: 'engagement_open-1')
    stub_const('PWN::Runtime::ArtifactRegistry::ROOT', File.join(@tmp, 'artifacts'))
    artifact = PWN::Runtime::ArtifactRegistry.spill(bytes: 'POST /api/Auth/Login x 50 -> 200 each time', session_id: 'stores')
    finding = { title: 'Login allows unlimited attempts', cwe: 'CWE-307', cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
                cvss_score: 5.3, affected_asset: 'http://127.0.0.1/api/Auth/Login', poc: 'for i in $(seq 50); do curl -s -X POST http://127.0.0.1/api/Auth/Login; done',
                attack_chain_refs: [], remediation: 'Rate-limit and lock out after repeated failures.', confidence: 0.9,
                artifact_handles: [{ handle: artifact[:handle], kind: 'poc', label: 'login-burst.log' }],
                severity_justification: 'Credential stuffing is unthrottled; no account takeover demonstrated yet.',
                reproduction_steps: ['Send 50 login attempts.', 'Observe that every response is 200 with no lockout.'] }
    recorded = dispatch('finding_record', finding)
    expect(recorded[:success]).to be(true), recorded.inspect
    expect(File.read(PWN::Triage::Findings::FILE)).to include('Login allows unlimited attempts')
  end

  it 'still sandboxes tools that write where the operator points' do
    expect(PWN::AI::Sandbox).to receive(:protect_call).once.and_return('{"success":true}')
    dispatch('finding_report', { format: 'json', path: File.join(@tmp, 'out', 'report.json') })
  end

  it 'classifies a sandbox denial apart from host permission errors in the mistakes ledger' do
    error = 'repository protection: Errno::EACCES: Permission denied @ rb_sysopen - /home/x/.pwn/engagements/sb.json'
    expect(PWN::AI::Agent::Learning::Mistakes.error_class(error: error)).to eq('sandbox_deny')
    expect(PWN::AI::Agent::Learning::Mistakes.error_class(error: 'Errno::EACCES: Permission denied @ rb_sysopen - /etc/shadow')).to eq('perm_denied')
    expect(PWN::AI::Agent::Learning::Mistakes::FAMILY_FIXES['sandbox_denied']).to include('host permissions are not the cause')
  end
end
