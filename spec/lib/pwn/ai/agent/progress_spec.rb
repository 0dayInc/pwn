# frozen_string_literal: true

require 'spec_helper'
require 'json'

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

  it 'records tool counts, URLs, hosts, written files, findings and the engagement from dispatches' do
    shell('curl -s http://127.0.0.1/index.html')
    shell('curl -s http://127.0.0.1/api/auth/login -d x=y')
    shell('curl -s http://127.0.0.1/index.html')
    shell('curl -s http://127.0.0.1/login.html -o /tmp/sb/login.html')
    shell('ls /nope', '{"success":false,"error":"missing"}')
    described_class.note!(name: 'engagement_open', args: { name: 'sb' }, result: '{"success":true}')
    described_class.note!(name: 'finding_record', args: { title: 'IDOR' }, result: '{"success":true,"result":{"id":"f1","claimed_severity":"high"}}')
    described_class.note!(name: 'finding_record', args: { title: 'bad' }, result: '{"success":false,"error":"evidence required"}')
    described_class.note!(name: 'finding_report', args: { format: 'pdf', path: '/tmp/webapp/report.pdf' }, result: '{"path":"/tmp/webapp/report.pdf","bytes":10}')
    ledger = described_class.current
    expect(ledger[:tools]).to include('shell' => 5, 'finding_record' => 2, 'engagement_open' => 1)
    expect(ledger[:failed]).to include('shell' => 1, 'finding_record' => 1)
    expect(ledger[:urls].to_a).to eq(%w[http://127.0.0.1/index.html http://127.0.0.1/api/auth/login http://127.0.0.1/login.html])
    expect(ledger[:hosts].to_a).to eq(['127.0.0.1'])
    expect(ledger[:written].to_a).to include('/tmp/sb/login.html', '/tmp/webapp/report.pdf')
    expect(ledger[:findings]).to eq(1)
    expect(ledger[:engagement]).to eq('sb')
  end

  it 'renders a bounded block that names the unmet deliverable and points at the evidence chain when nothing was recorded' do
    14.times { |n| shell("curl -s http://127.0.0.1/api/endpoint#{n}") }
    described_class.note_unmet!(unmet: ['deliverable_missing:/tmp/webapp/report.pdf'])
    text = described_class.block
    expect(text).to start_with(described_class::MARK)
    expect(text).to include('shell×14')
    expect(text).to include('URLs already requested (14 of 14)')
    expect(text).to include('findings recorded: 0')
    expect(text).to include('still unmet: deliverable_missing:/tmp/webapp/report.pdf')
    expect(text).to include('finding_record')
    expect(text).to include("finding_report(format: 'pdf', path: '/tmp/webapp/report.pdf')")
    expect(text.bytesize).to be <= described_class::MAX_BYTES
    expect(described_class.block).to eq(text)
  end

  it 'stays under MAX_BYTES with hundreds of distinct URLs by showing only the most recent ones' do
    300.times { |n| shell("curl -s http://127.0.0.1/api/v1/resource/#{n}/details?expand=all&page=#{n}") }
    text = described_class.block
    expect(text.bytesize).to be <= described_class::MAX_BYTES
    expect(text).to include("(#{described_class::MAX_URLS} of 300)")
    expect(text).to include('/resource/299/')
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
    expect(first[2][:content]).to include('/127.0.0.1/5')
    shell('curl http://127.0.0.1/six')
    again = described_class.inject!(messages: first, min_calls: 6)
    progress = again.select { |m| m[:content].to_s.start_with?(described_class::MARK) }
    expect(progress.length).to eq(1)
    expect(progress.first[:content]).to include('/127.0.0.1/six')
    expect(again.first[:role]).to eq('system')
    expect(again[1][:content]).to eq(request)
    expect(again.last[:role]).to eq('tool')
  end

  it 'is inert without a ledger and nil before any tool ran' do
    expect(described_class.block).to be_nil
    described_class.reset!
    expect(described_class.note!(name: 'shell', args: { command: 'id' }, result: 'ok')).to be_nil
    msgs = [{ role: 'user', content: 'hi' }]
    expect(described_class.inject!(messages: msgs)).to eq(msgs)
  end
end
