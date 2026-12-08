# frozen_string_literal: true

require 'spec_helper'
require 'json'
require 'fileutils'

# The PROGRESS block is the only memory a short-context model keeps of a long
# run. Its byte budget must shrink what was already done (endpoints, hosts,
# files) to counts before it touches the lines that decide the next step
# (findings, unmet, checklist, next), and the ledger must describe what was
# requested of the target, not every string that looked like a URL or a path.
describe PWN::AI::Agent::Progress, 'ledger budget and hygiene' do
  include_context 'pwn tmp sandbox'

  let(:report) { File.join(@tmp, 'out', 'report.pdf') }
  let(:request) { "Analyze the web app at http://127.0.0.1 for vulnerabilities. Once complete, write a PDF report to #{report}" }
  let(:ok) { '{"success":true,"result":{"stdout":"HTTP/1.1 200 OK","exit":0}}' }

  before { described_class.begin!(request: request) }

  after { described_class.reset! }

  def shell(command, result = ok)
    described_class.note!(name: 'shell', args: { 'command' => command }, result: result)
  end

  def endpoints
    described_class.current[:endpoints]
  end

  describe 'endpoints' do
    it 'resolves shell variables, loop items and script string concatenation into the endpoints actually requested' do
      shell("cd /tmp && B=http://127.0.0.1\nfor u in alice bob; do\n  curl -s -X POST $B/api/Auth/Register -d \"{\\\"u\\\":\\\"$u\\\"}\"\ndone")
      shell("for p in /api/a /api/b; do curl -s -o /dev/null 'http://127.0.0.1$p'; done")
      described_class.note!(name: 'pwn_eval', args: { 'code' => "base = \"http://127.0.0.1:8080\"\nuri = URI(\"\#{base}/api/Auth/Login\")\nother = base + \"/api/Transaction/GetTransactions\"" }, result: ok)
      expect(endpoints['http://127.0.0.1'].keys).to eq(%w[/api/Auth/Register /api/a /api/b])
      expect(endpoints['http://127.0.0.1']['/api/Auth/Register']).to eq([2, 2, Set['POST']])
      expect(endpoints['http://127.0.0.1']['/api/a']).to eq([1, 3, Set['GET']])
      expect(endpoints['http://127.0.0.1:8080'].keys).to eq(%w[/api/Auth/Login /api/Transaction/GetTransactions])
      expect(endpoints.values.flat_map(&:keys)).not_to include('/', '$p')
    end

    it 'keeps one row per path however it was called: query strings cut, credentials dropped, shell syntax trimmed, payloads capped' do
      shell('curl -s "http://127.0.0.1/api/User/GetUserDetails?user=alice%40lab.test%27%20OR%20%271%27=%271"')
      shell("curl -s 'http://127.0.0.1/api/User/GetUserDetails?user=bob%40lab.test'")
      shell('curl -s -c jar.txt http://user:pass@127.0.0.1/api/Auth/Login;')
      shell("curl -s http://127.0.0.1/api/#{'x' * 200}")
      rows = endpoints['http://127.0.0.1']
      expect(rows['/api/User/GetUserDetails'].first).to eq(2)
      expect(rows.keys).to include('/api/Auth/Login')
      expect(rows.keys.map(&:length).max).to be <= described_class::ENDPOINT_MAX
      expect(described_class.current[:hosts].to_a).to eq(['127.0.0.1'])
      expect(JSON.generate(endpoints)).not_to include('user:pass', ';')
    end

    it 'does not count a refused call, a read of a spilled result, a recall or an evidence-store call as reaching a target' do
      deny = '{"success":false,"error":"out_of_scope: api.lab.test","code":"SCOPE_DENY","violating":["api.lab.test"]}'
      shell('curl -s http://api.lab.test/data', deny)
      shell('nmap -sV 10.9.9.9', '[pwn-ai] Not executed: ToolGuard denied the command')
      described_class.note!(name: 'artifact_read', args: { 'path' => '/home/op/.pwn/artifacts/r/a.bin', 'offset' => 0 }, result: '{"success":true,"result":{"body":"see http://10.9.9.9/admin","bytes":5,"total_bytes":5,"eof":true}}')
      described_class.note!(name: 'memory_recall', args: { 'query' => 'http://10.9.9.9/admin' }, result: '{"success":true,"result":[]}')
      described_class.note!(name: 'engagement_open', args: { 'name' => 'lab', 'scope_domains' => ['api.lab.test'] }, result: '{"success":true,"result":{"name":"lab"}}')
      described_class.note!(name: 'finding_record', args: { 'title' => 'x', 'affected_asset' => 'http://10.9.9.9/admin' }, result: '{"success":true,"result":{"id":"f1","claimed_severity":"high"}}')
      expect(endpoints).to eq({})
      expect(described_class.current[:hosts]).to be_empty
      expect(described_class.current[:tools]).to include('shell' => 2, 'artifact_read' => 1)
      expect(described_class.current[:failed]).to include('shell' => 2)
    end
  end

  describe 'files written' do
    it 'lists only non-empty regular files newer than the request, never reads of older files or the harness stores' do
      fresh = File.join(@tmp, 'work', 'swagger.json')
      stale = File.join(@tmp, 'work', 'old_dump.txt')
      empty = File.join(@tmp, 'work', 'empty.txt')
      store = File.join(@tmp, '.pwn', 'findings.jsonl')
      FileUtils.mkdir_p([File.dirname(fresh), File.dirname(store)])
      File.write(stale, 'old')
      File.utime(Time.now - 3600, Time.now - 3600, stale)
      File.write(empty, '')
      File.write(store, '{}')
      File.write(fresh, '{"openapi":"3.0"}')
      shell("cat #{stale} 2>/dev/null | head -5")
      shell("curl -s http://127.0.0.1/swagger/v1/swagger.json -o #{fresh}; touch #{empty}")
      shell("python3 -c \"import json; print(open('#{store}').read())\"")
      described_class.note!(name: 'artifact_read', args: { 'path' => fresh, 'offset' => 0 }, result: '{"success":true,"result":{"bytes":17,"total_bytes":17,"eof":true}}')
      expect(described_class.current[:written].to_a).to eq([fresh])
    end

    it 'judges the deliverable clause against the file: absent, empty, older than this request, written' do
      labels = -> { described_class.checklist.first[:label].delete_prefix("PDF #{report} ") }
      expect(labels.call).to eq('absent')
      FileUtils.mkdir_p(File.dirname(report))
      File.write(report, '')
      expect(labels.call).to eq('empty')
      File.write(report, '%PDF-1.4 earlier run')
      File.utime(Time.now - 7200, Time.now - 7200, report)
      expect(labels.call).to eq('older than this request')
      expect(described_class.checklist.first[:done]).to be(false)
      File.write(report, '%PDF-1.4 this run')
      expect(labels.call).to eq('written')
      expect(described_class.checklist.first[:done]).to be(true)
    end
  end

  describe 'block budget' do
    def decisions(text)
      text.lines.map(&:chomp).select { |line| line.start_with?('- findings recorded', '- still unmet', '- checklist', '- next') }
    end

    it 'never cuts the findings, unmet, checklist or next lines however long the history grows' do
      400.times { |n| shell("curl -s http://127.0.0.1/api/v2/#{'segment' * 3}/#{n}/details") }
      60.times do |n|
        out = File.join(@tmp, "health_#{n}.txt")
        File.write(out, 'ok')
        shell("curl -s http://127.0.0.1/health > #{out}")
      end
      described_class.note_unmet!(unmet: ["deliverable_missing:#{report}", 'readback_missing:/tmp/evidence/dump.txt'])
      text = described_class.block
      expect(text.bytesize).to be <= described_class::MAX_BYTES
      lines = text.lines.map(&:chomp)
      expect(lines.first).to start_with(described_class::MARK)
      expect(decisions(text).length).to eq(4)
      expect(lines.last).to eq("- next: record each issue you have already confirmed with finding_record (evidence = the exact request/response), verify it, then finding_report(format: 'pdf', path: '#{report}')")
      expect(text).to include("- still unmet: deliverable_missing:#{report}, readback_missing:/tmp/evidence/dump.txt")
      expect(text).to include("- checklist: open: PDF #{report} absent · open: findings recorded: 0 · done: 127.0.0.1 probed")
      endpoints_line = lines.find { |line| line.start_with?('- endpoints requested on http://127.0.0.1 (401 distinct; most repeated first): /health×60') }
      expect(endpoints_line).to match(/\+\d+ more\z/)
      expect(lines.find { |line| line.start_with?('- files written') }).to match(/\+\d+ more\z/)
      expect(text).not_to include('…')
    end

    it 'drops a stale deliverable gap once the file is fresh and lets the request complete' do
      shell('curl -s http://127.0.0.1/')
      described_class.note!(name: 'finding_record', args: { 'title' => 'IDOR' }, result: '{"success":true,"result":{"id":"f1","claimed_severity":"high"}}')
      described_class.note_unmet!(unmet: ["deliverable_missing:#{report}"])
      expect(described_class.block).to include("- next: write #{report} now")
      expect(described_class.complete?).to be(false)
      FileUtils.mkdir_p(File.dirname(report))
      File.write(report, '%PDF-1.4 report')
      expect(described_class.block).not_to include('still unmet', '- next:')
      expect(described_class.complete?).to be(true)
      expect(described_class.block).to include("done: PDF #{report} written")
    end
  end
end
