# frozen_string_literal: true

require 'spec_helper'
require 'json'
require 'tmpdir'
require 'fileutils'

# The PROGRESS ledger is the host's memory of a mission: built from tool
# dispatches, re-injected after compaction, never from model prose.
describe PWN::AI::Agent::Progress do
  include_context 'pwn tmp sandbox'

  let(:request) { 'Exhaustively analyze the web application at http://127.0.0.1 for vulnerabilities. Save a PDF report to /tmp/webapp/report.pdf' }

  before { described_class.begin!(request: request) }

  after { described_class.reset! }

  def shell(command, result = '{"success":true,"stdout":"ok"}')
    described_class.note!(name: 'shell', args: { command: command }, result: result)
  end

  it 'records tool counts, endpoints, hosts, fresh files, findings and the engagement from dispatches' do
    login = File.join(@tmp, 'sb', 'login.html')
    report = File.join(@tmp, 'webapp', 'report.pdf')
    FileUtils.mkdir_p([File.dirname(login), File.dirname(report)])
    File.write(login, '<html>')
    File.write(report, '%PDF-1.4')
    shell('curl -s http://127.0.0.1/index.html')
    shell('curl -s http://127.0.0.1/api/auth/login -d x=y')
    shell('curl -s http://127.0.0.1/index.html')
    shell("curl -s http://127.0.0.1/login.html -o #{login}")
    shell('ls /nope', '{"success":false,"error":"missing"}')
    described_class.note!(name: 'engagement_open', args: { name: 'sb' }, result: '{"success":true}')
    described_class.note!(name: 'finding_record', args: { title: 'IDOR' }, result: '{"success":true,"result":{"id":"f1","claimed_severity":"high"}}')
    described_class.note!(name: 'finding_record', args: { title: 'bad' }, result: '{"success":false,"error":"evidence required"}')
    described_class.note!(name: 'finding_report', args: { format: 'pdf', path: report }, result: JSON.generate(path: report, bytes: 10, findings: 1, engagement: 'sb'))
    ledger = described_class.current
    expect(ledger[:tools]).to include('shell' => 5, 'finding_record' => 2, 'engagement_open' => 1)
    expect(ledger[:failed]).to include('shell' => 1, 'finding_record' => 1)
    expect(ledger[:endpoints]).to eq('http://127.0.0.1' => { '/index.html' => [2, 3, Set['GET']], '/api/auth/login' => [1, 2, Set['POST']], '/login.html' => [1, 4, Set['GET']] })
    expect(ledger[:hosts].to_a).to eq(['127.0.0.1'])
    expect(ledger[:written].to_a).to eq([login, report])
    expect(ledger[:findings]).to eq(1)
    expect(ledger[:engagement]).to eq('sb')
    expect(ledger[:reports]).to eq(report => { renders: 1, findings: 1, sha256: nil, same: false, engagement: 'sb' })
  end

  it 'renders a bounded block that names the unmet deliverable and points at the evidence chain when nothing was recorded' do
    14.times { |n| shell("curl -s http://127.0.0.1/api/endpoint#{n}") }
    described_class.note_unmet!(unmet: ['deliverable_missing:/tmp/webapp/report.pdf'])
    text = described_class.block
    expect(text).to start_with(described_class::MARK)
    expect(text).to include('shell×14')
    expect(text).to include('endpoints requested on http://127.0.0.1 (14 distinct; most repeated first): /api/endpoint13 /api/endpoint12')
    expect(text).to include('findings recorded: 0')
    expect(text).to include('still unmet: deliverable_missing:/tmp/webapp/report.pdf')
    expect(text).to include('finding_record')
    expect(text).to include("finding_report(format: 'pdf', path: '/tmp/webapp/report.pdf')")
    expect(text.bytesize).to be <= described_class::MAX_BYTES
    expect(described_class.block).to eq(text)
  end

  it 'stays under MAX_BYTES with hundreds of distinct endpoints by showing the most repeated first and counting the rest' do
    300.times { |n| shell("curl -s http://127.0.0.1/api/v1/resource/#{n}/details?expand=all&page=#{n}") }
    3.times { shell('curl -s http://127.0.0.1/api/v1/login') }
    text = described_class.block
    expect(text.bytesize).to be <= described_class::MAX_BYTES
    expect(text).to include('(301 distinct; most repeated first): /api/v1/login×3 /api/v1/resource/299/details')
    expect(text).to match(/\+\d+ more/)
    # The request names the PDF, so the next step already points at writing it once findings are recorded.
    expect(text).to end_with("- next: record each issue you have already confirmed with finding_record (evidence = the exact request/response), verify it, then finding_report(format: 'pdf', path: '/tmp/webapp/report.pdf')")
  end

  it 'injects one fresh PROGRESS message after the request once enough tools ran, replacing the previous one' do
    messages = [{ role: 'system', content: 'sys' }, { role: 'user', content: request },
                { role: 'assistant', content: '', tool_calls: [{ id: 'c1' }] }, { role: 'tool', tool_call_id: 'c1', content: 'x' }]
    shell('curl http://127.0.0.1/a')
    expect(described_class.inject!(messages: messages.dup, min_calls: 6).count { |m| m[:content].to_s.start_with?(described_class::MARK) }).to eq(0)
    6.times { |n| shell("curl http://127.0.0.1/#{n}") }
    first = described_class.inject!(messages: messages, min_calls: 6)
    expect(first[2][:role]).to eq('user')
    expect(first[2][:content]).to start_with(described_class::MARK)
    expect(first[2][:content]).to include('(7 distinct; most repeated first): /5 /4')
    shell('curl http://127.0.0.1/six')
    again = described_class.inject!(messages: first, min_calls: 6)
    progress = again.select { |m| m[:content].to_s.start_with?(described_class::MARK) }
    expect(progress.length).to eq(1)
    expect(progress.first[:content]).to include('(8 distinct; most repeated first): /six /5')
    expect(again.first[:role]).to eq('system')
    expect(again[1][:content]).to eq(request)
    expect(again.last[:role]).to eq('tool')
  end

  it 'speaks at the tail only when what decides the next step changed, never for counters alone' do
    6.times { |n| shell("curl http://127.0.0.1/#{n}") }
    first = described_class.tail_notice(min_calls: 6)
    expect(first).to start_with(described_class::MARK)
    shell('curl http://127.0.0.1/six')
    shell('curl http://127.0.0.1/seven')
    expect(described_class.tail_notice(min_calls: 6)).to be_nil, 'more endpoints and tool counts do not re-send the block'
    described_class.note!(name: 'finding_record', args: { title: 'IDOR' }, result: '{"success":true,"result":{"id":"f1","claimed_severity":"high"}}')
    again = described_class.tail_notice(min_calls: 6)
    expect(again).to start_with(described_class::MARK)
    expect(again).not_to eq(first)
    expect(described_class.tail_notice(min_calls: 6)).to be_nil
  end

  it 'is inert without a ledger and nil before any tool ran' do
    expect(described_class.block).to be_nil
    described_class.reset!
    expect(described_class.note!(name: 'shell', args: { command: 'id' }, result: 'ok')).to be_nil
    msgs = [{ role: 'user', content: 'hi' }]
    expect(described_class.inject!(messages: msgs)).to eq(msgs)
  end
end
