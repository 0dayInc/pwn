# frozen_string_literal: true

require 'spec_helper'
require 'json'
require 'fileutils'
require 'time'

# A rendered report states its findings as results. The host judges that
# claim from the findings store it owns: a report whose rows no PoC ever
# reproduced keeps the request open, steers the model to finding_record
# op=verify, bounces a final that ignores it, and ends as blocked rather than
# complete when nothing changes. A request that only renders earlier work is
# never asked to reproduce it.
describe PWN::AI::Agent::Progress, 'issue work' do
  include_context 'pwn tmp sandbox'

  before(:all) do
    PWN::AI::Agent::Registry.discover(force: true)
    load '/opt/pwn/lib/pwn/ai/agent/tools/finding_record.rb'
  end

  let(:progress) { described_class }
  let(:report) { File.join(@tmp, 'out', 'pentest-report.pdf') }
  let(:request) { "Analyze the web app at http://127.0.0.1 for vulnerabilities. Once complete, write a PDF report to #{report}" }
  let(:ok) { '{"success":true,"result":{"stdout":"HTTP/1.1 200 OK","exit":0}}' }
  let(:finding_report) { PWN::AI::Agent::Registry.lookup(name: 'finding_report')[:handler] }
  let(:evidence) do
    path = File.join(@tmp, 'evidence', 'balance.txt')
    FileUtils.mkdir_p(File.dirname(path))
    File.write(path, 'GET /api/User/GetAvailableFunds?user=bob -> 200 {"balance":100}')
    path
  end

  before do
    allow(Dir).to receive(:home).and_return(@tmp)
    stub_const('PWN::Engagement::ROOT', File.join(@tmp, '.pwn', 'engagements'))
    stub_const('PWN::Engagement::ACTIVE_FILE', File.join(@tmp, '.pwn', 'engagements', 'active'))
    progress.begin!(request: request)
  end

  after { progress.reset! }

  def record(title, poc)
    PWN::Triage::Findings.record_structured(
      title: title, cwe: 'CWE-639', cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N', cvss_score: 6.5,
      affected_asset: 'http://127.0.0.1/api/User/GetAvailableFunds', poc: poc, attack_chain_refs: [], remediation: 'Authorize by owner.',
      confidence: 0.9, evidence_paths: [evidence], engagement_id: 'lab'
    )
  end

  def render!
    result = finding_report.call({ format: 'pdf', path: report, engagement: 'lab' })
    progress.note!(name: 'finding_report', args: { format: 'pdf', path: report, engagement: 'lab' }, result: JSON.generate(success: true, result: result))
    result
  end

  def probe!
    progress.note!(name: 'shell', args: { 'command' => 'curl -s http://127.0.0.1/api/User/GetAvailableFunds?user=bob' }, result: ok)
  end

  it 'keeps a request open while the report it rendered lists findings no PoC reproduced, then closes it on a real verification' do
    probe!
    first = record('IDOR on GetAvailableFunds', "printf '{\"balance\":100}'")
    record('IDOR on GetUserDetails', "printf 'no such user'")
    rendered = render!
    expect(rendered).to include(findings: 2, engagement: 'lab', reproduced: 0, unverified: 2)

    verdict = progress.issue_work
    expect(verdict).to include(reported: 2, reproduced: 0, pending: 2, live: true, open: true, engagements: ['lab'], path: report)
    expect(verdict[:ids]).to contain_exactly(first[:id], an_instance_of(String))
    expect(verdict[:unmet]).to eq("issue_work_unverified:0 of 2 findings in #{report} reproduced (2 never executed)")

    labels = progress.checklist.map { |item| [item[:label], item[:done]] }
    expect(labels).to include(["PDF #{report} written", true], ['findings recorded: 0', false], ['reported findings reproduced: 0 of 2', false], ['127.0.0.1 probed', true])
    expect(progress.complete?).to be(false)
    expect(progress.finish_steer!(messages: [])).to be_nil

    block = progress.block
    expect(block).to include("- report rendered: #{report} — 2 findings from engagement lab; 0 reproduced, 2 never executed")
    expect(block.lines.last).to start_with('- next: the report lists 2 findings none of which this host saw reproduced: run each PoC with finding_record(op: \'verify\'')
    expect(block.lines.last).to include("'#{first[:id]}'", "re-render #{report}")

    unmet = PWN::AI::Agent::Loop.send(:completion_unmet, request: request, messages: [])
    expect(unmet).to include(verdict[:unmet])
    nudge = PWN::AI::Agent::Loop.send(:completion_nudge, unmet: unmet)
    expect(nudge).to start_with('[pwn-ai] The report states findings this host never saw reproduced: 0 of 2 findings')
    expect(nudge).to include("finding_record(op: 'verify'", "'#{first[:id]}'", 'Do not declare completion from the rendered file alone')

    # The PoC runs on the host: its output carries the impact, so the row is reproduced.
    PWN::Triage::Findings.verify(id: first[:id], kind: 'script', impact: '"balance":100')
    expect(progress.issue_work).to include(reported: 2, reproduced: 1, pending: 1, open: false, unmet: nil)
    labels = progress.checklist.map { |item| [item[:label], item[:done]] }
    expect(labels).to include(['findings recorded: 0', true], ['reported findings reproduced: 1 of 2', true])
    expect(progress.complete?).to be(true)
    expect(PWN::AI::Agent::Loop.send(:completion_unmet, request: request, messages: [])).not_to include(a_string_starting_with('issue_work_unverified'))
    expect(render!).to include(reproduced: 1, unverified: 1)
    expect(progress.block).to include("- report rendered: #{report} ×2 — 2 findings from engagement lab; 1 reproduced, 1 never executed")
  end

  it 'does not ask a request that only renders earlier work to reproduce it, and leaves a nested loop alone' do
    summary = File.join(@tmp, 'out', 'engagement-summary.pdf')
    progress.begin!(request: "Render the lab engagement report to #{summary}")
    record('IDOR on GetAvailableFunds', "printf 'x'")
    result = finding_report.call({ format: 'pdf', path: summary, engagement: 'lab' })
    progress.note!(name: 'finding_report', args: { format: 'pdf', path: summary, engagement: 'lab' }, result: JSON.generate(success: true, result: result))
    verdict = progress.issue_work
    expect(verdict).to include(reported: 1, reproduced: 0, pending: 1, live: false, open: false, unmet: nil)
    expect(progress.checklist.map { |item| item[:label] }).to eq(["PDF #{summary} written"])
    expect(progress.complete?).to be(true)

    progress.begin!(request: request)
    probe!
    render!
    expect(progress.issue_work[:open]).to be(true)
    Thread.current[:pwn_loop_nested] = true
    expect(PWN::AI::Agent::Loop.send(:completion_unmet, request: request, messages: [])).not_to include(a_string_starting_with('issue_work_unverified'))
  ensure
    Thread.current[:pwn_loop_nested] = nil
  end

  it 'ends a final that repeats the same unreproduced report as blocked instead of complete' do
    probe!
    record('IDOR on GetAvailableFunds', "printf 'x'")
    render!
    unmet = PWN::AI::Agent::Loop.send(:completion_unmet, request: request, messages: [])
    issue = unmet.grep(/\Aissue_work_unverified:/)
    expect(issue.length).to eq(1)
    runtime = instance_double(PWN::AI::Agent::RequestRuntime, contract: { required_artifacts: [report] }, observations: {}, request: request)
    allow(runtime).to receive(:finish!)
    gap = PWN::AI::Agent::TurnFinalizer::TurnNotice::Gap.new({}, false)
    expect(gap.stop_reason(issue, false, runtime)).to be_nil
    expect(gap.stop_reason(issue, false, runtime)).to eq('unchanged_evidence')
    notice = PWN::AI::Agent::TurnFinalizer::TurnNotice.new.unfinished(runtime: runtime, unmet: issue, reason: 'unchanged_evidence')
    expect(notice).to start_with('[pwn-ai] blocked: The outstanding requirement is unchanged; there is no new evidence to check.')
    expect(notice).to include("Reported findings were not reproduced: 0 of 1 findings in #{report} reproduced (1 never executed).")
    expect(notice).not_to include('The requested work was not verified')
    expect(runtime).to have_received(:finish!).with(hash_including(status: 'blocked', unmet: issue + ['unchanged_evidence']))
  end

  it 'tells an empty report whether the findings held elsewhere were recorded by this request or an earlier one' do
    PWN::Engagement.open(name: 'lab-blackbox', scope_domains: ['127.0.0.1'])
    row = record('IDOR on GetAvailableFunds', "printf 'x'")
    now = finding_report.call({ format: 'pdf', path: report })
    expect(now).to include(success: false, code: 'REPORT_EMPTY', findings_by_engagement: { 'lab' => 1 }, recorded_this_request: { 'lab' => 1 })
    expect(now[:next]).to eq("call finding_report again with engagement: 'lab' (or record findings under the active engagement first)")

    lines = File.readlines(PWN::Triage::Findings::FILE).map { |line| JSON.parse(line) }
    lines.each { |line| line['at'] = '2020-01-01T00:00:00Z' if line['id'] == row[:id] }
    File.write(PWN::Triage::Findings::FILE, "#{lines.map { |line| JSON.generate(line) }.join("\n")}\n")
    earlier = finding_report.call({ format: 'pdf', path: report })
    expect(earlier).to include(success: false, code: 'REPORT_EMPTY', findings_by_engagement: { 'lab' => 1 }, recorded_this_request: {})
    expect(earlier[:next]).to eq("the 1 findings held elsewhere were recorded before this request (0 verified): record what this request confirmed under the active engagement, or verify those rows with finding_record(op: 'verify') before reporting them with engagement: 'lab'")
    expect(File.exist?(report)).to be(false)
  end
end
