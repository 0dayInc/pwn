# frozen_string_literal: true

require 'spec_helper'
require 'json'

# Regression for the e865f037 mission: the request is the authorization.
# The model widened its own engagement (e-mail domains from payloads, a
# link-local range, unrelated public hosts) to silence scope denials that were
# mostly shell variables glued to the target host, URL-encoded e-mail domains
# and code identifiers; an empty render then overwrote the PDF deliverable.
describe PWN::Engagement, 'scope pinned to the request (e865f037 regression)' do
  include_context 'pwn tmp sandbox'

  let(:request) { 'Analyze the web app at http://127.0.0.1 for vulnerabilities. Once complete, write a PDF report to /tmp/webapp/pentest-report.pdf' }

  before do
    allow(Dir).to receive(:home).and_return(@tmp)
    stub_const('PWN::Engagement::ROOT', File.join(@tmp, '.pwn', 'engagements'))
    stub_const('PWN::Engagement::ACTIVE_FILE', File.join(@tmp, '.pwn', 'engagements', 'active'))
    stub_const('PWN::Triage::Findings::FILE', File.join(@tmp, '.pwn', 'findings.jsonl'))
    PWN::AI::Agent::Registry.discover
    PWN::AI::Agent::Progress.begin!(request: request)
  end

  after { PWN::AI::Agent::Progress.reset! }

  def targets(text)
    described_class.send(:scope_targets, value: text)
  end

  it 'reads the literal host out of shell variables, trailing punctuation and URL-encoded payloads' do
    expect(targets('B=http://127.0.0.1; curl -s "$B/api/users/details?user=user%40example.com%27%20OR%20%271%27=%271"')).to eq(['127.0.0.1'])
    expect(targets("for p in /api/a /api/b; do curl -s -o /dev/null 'http://127.0.0.1$p'; done")).to eq(['127.0.0.1'])
    expect(targets('curl -s http://127.0.0.1${path}; curl http://127.0.0.1:$port/')).to eq(['127.0.0.1'])
    expect(targets('echo done; curl http://127.0.0.1;')).to eq(['127.0.0.1'])
    expect(targets(%q(curl -s -X POST http://127.0.0.1/api/auth/login -d '{"userName":"user@example.com","password":"x"}'))).to eq(['127.0.0.1'])
  end

  it 'does not read code identifiers, header values or data files as hosts' do
    expect(targets("python3 - <<'EOF'\nimport urllib.parse\nhost = urllib.parse.urlparse(u).hostname\nEOF")).to eq([])
    expect(targets("curl -sI http://127.0.0.1/ | grep -i 'X-Powered-By: ASP.NET'")).to eq(['127.0.0.1'])
    expect(targets('cat /tmp/x/findings.jsonl | jq .; grep self.link page.html')).to eq([])
  end

  it 'still names real destinations' do
    expect(targets('nslookup evil.com; curl -s http://www.example.org/')).to eq(%w[www.example.org evil.com])
    expect(targets('nmap -sV 169.254.169.254')).to eq(['169.254.169.254'])
  end

  it 'lets a mission open an engagement only for what the request names' do
    expect(described_class.unauthorized_scope(scope_cidrs: ['127.0.0.1/32', '127.0.0.0/8'], scope_domains: %w[127.0.0.1 localhost], targets: ['127.0.0.1'], request: request)).to eq([])
    bad = described_class.unauthorized_scope(scope_cidrs: ['127.0.0.1/32', '169.254.169.254/32', '169.254.0.0/16'], scope_domains: %w[localhost example.net 40example.net evil.com www.example.org], targets: ['127.0.0.1'], request: request)
    expect(bad).to eq(%w[169.254.169.254/32 169.254.0.0/16 example.net 40example.net evil.com www.example.org])
    expect(described_class.unauthorized_scope(scope_domains: ['api.acme.example', 'acme.example'], targets: ['acme.example'], request: 'Test acme.example')).to eq([])
    expect(described_class.unauthorized_scope(scope_domains: ['acme.example'], targets: ['api.acme.example'], request: 'Test https://api.acme.example')).to eq(['acme.example'])
    expect(described_class.unauthorized_scope(scope_cidrs: ['10.0.0.0/24'], targets: ['10.0.0.9'], request: 'Scan 10.0.0.0/24 starting at 10.0.0.9')).to eq([])
    expect(described_class.unauthorized_scope(scope_domains: ['anything.example'], targets: [], request: 'Open an engagement')).to eq([])
  end

  it 'refuses engagement_open widening as a scope decision and leaves the engagement untouched' do
    handler = PWN::AI::Agent::Registry.lookup(name: 'engagement_open')[:handler]
    opened = handler.call({ name: 'webapp-blackbox', scope_domains: ['127.0.0.1'], scope_cidrs: ['127.0.0.1/32'] })
    expect(opened).to include(name: 'webapp-blackbox', active: true), opened.inspect
    widened = handler.call({ name: 'webapp-blackbox', scope_domains: %w[127.0.0.1 localhost example.net www.example.org], scope_cidrs: ['127.0.0.0/8', '169.254.0.0/16'] })
    expect(widened).to include(success: false, code: 'SCOPE_DENY', violating: %w[169.254.0.0/16 example.net www.example.org])
    expect(widened[:hint]).to include('pinned to the targets the request names (127.0.0.1)', 'engagement was not changed')
    status = described_class.status(name: 'webapp-blackbox')
    expect(JSON.generate(status)).not_to include('example.org', 'example.net', '169.254')
  end

  it 'reports on the active engagement by default and refuses to write an empty report over findings held elsewhere' do
    handler = PWN::AI::Agent::Registry.lookup(name: 'finding_report')[:handler]
    described_class.open(name: 'webapp-pentest', scope_domains: ['127.0.0.1'])
    evidence = File.join(@tmp, 'out', 'idor.txt')
    FileUtils.mkdir_p(File.dirname(evidence))
    File.write(evidence, 'GET /api/transactions?accountId=2 -> 200 with another user rows')
    row = { title: 'IDOR on /api/transactions', cwe: 'CWE-639', cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N', cvss_score: 6.5,
            affected_asset: 'http://127.0.0.1/api/transactions', poc: 'curl …', attack_chain_refs: [], remediation: 'Authorize by owner.', confidence: 0.9,
            evidence_paths: [evidence], engagement_id: 'webapp-pentest' }
    PWN::Triage::Findings.record_structured(row)
    path = File.join(@tmp, 'out', 'pentest-report.pdf')
    File.write(path, 'earlier good report')
    empty = handler.call({ format: 'pdf', path: path, engagement: 'webapp-blackbox' })
    expect(empty).to include(success: false, code: 'REPORT_EMPTY')
    expect(empty[:findings_by_engagement]).to eq('webapp-pentest' => 1)
    expect(empty[:next]).to include("engagement: 'webapp-pentest'")
    expect(File.read(path)).to eq('earlier good report')
    listed = handler.call({ format: 'list' })
    expect(listed.length).to eq(1)
    expect(listed.first[:engagement_id] || listed.first['engagement_id']).to eq('webapp-pentest')
  end
end
