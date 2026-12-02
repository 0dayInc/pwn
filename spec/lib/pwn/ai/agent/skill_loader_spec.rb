# frozen_string_literal: true

require 'spec_helper'

# Retrieval-augmented skills: the request, not the model, decides which
# SKILL.md files ride along; mission outcomes reweight the ranking.
describe PWN::AI::Agent::SkillLoader do
  include_context 'pwn tmp sandbox'

  def skill(name, description, body, allowed: %w[pwn terminal])
    content = "---\nname: #{name}\ndescription: #{description}\nallowed-tools: #{allowed.join(', ')}\n---\n#{body}"
    { type: :instruction, format: :agentskills, path: "/fixture/#{name}/SKILL.md", dir: "/fixture/#{name}", content: content,
      description: description, frontmatter: { 'name' => name, 'description' => description }, references: [], allowed_tools: allowed }
  end

  let(:web_body) do
    <<~MD
      # Web Application Penetration Testing

      Use when the surface is an HTTP app or API.

      ## When to use

      - "WSTG this app", "OWASP Top 10", auth, session, XSS, CSRF, SSRF, injection

      ## Tooling

      - `PWN::Plugins::BurpSuite` or `Zaproxy`, `TransparentBrowser` through the proxy

      ## Procedure

      1. Map the app: roles, session mechanism, API surface.
      2. Walk WSTG info-gathering, config, identity, authz.
      3. Prove each finding with one request/response pair.

      ## Pitfalls

      - A crawl with no replay is not a WSTG pass.

      ## Verification

      Each claimed finding cites a saved request and a WSTG/CWE id.
    MD
  end

  let(:catalog) do
    {
      'web-application-penetration-testing': skill('web-application-penetration-testing', 'Test web apps and APIs with OWASP WSTG, Burp, and TransparentBrowser.', web_body),
      'github-code-review': skill('github-code-review', 'Review PRs: diffs, inline comments via gh or REST.', "# GitHub Code Review\n\nReview source code changes before pushing. #{'Apply the review checklist to every file. ' * 40}", allowed: %w[terminal]),
      'reverse-engineering-binaries': skill('reverse-engineering-binaries', 'Triage a binary with checksec, disassembly, and PWN::Plugins.', "# Reverse Engineering\n\nUse when a binary or firmware image must be understood.\n\n## Procedure\n\n1. checksec\n2. disassemble\n"),
      'apple-reminders': skill('apple-reminders', 'Apple Reminders via remindctl: add, list, complete.', "# Reminders\n\nAdd a reminder with a time.\n", allowed: %w[terminal]),
      'pwn/reports/format/pdf': skill('pwn/reports/format/pdf', 'Drive PWN::Reports::Format::PDF from pwn_eval.', "# PWN::Reports::Format::PDF\n\nGenerate a PDF report.\n\n## Methods\n\n- generate(results_hash:, dir_path:, report_name:)\n#{'- helper_method\n' * 200}"),
      'pwn/scan/nmap_it': skill('pwn/scan/nmap_it', 'Drive PWN::Scan::NmapIt from pwn_eval.', "# PWN::Scan::NmapIt\n\nRun nmap scans.\n")
    }
  end

  let(:request) do
    'Exhaustively analyze the OWASP SecureBank docker application currently running, for vulnerabilities (http://127.0.0.1). ' \
      '100% test coverage is a hard requirement. Ensure no source code is reviewed (black box). Save a PDF report to /tmp/securebank_pentest/container_pentest-PWN.pdf'
  end

  def record(klass:, skills:, success:)
    PWN::AI::Agent::Metrics.record_mission(
      request: 'pentest', request_class: klass, elapsed: 1, hops: 2, tool_calls: 1,
      skills_loaded: skills, status: success ? 'complete' : 'incomplete', success: success
    )
  end

  before do
    stub_const('PWN::AI::Agent::Metrics::MISSION_FILE', File.join(@tmp, 'mission_metrics.jsonl'))
    described_class.reset!
  end

  after { described_class.reset! }

  describe '.rank' do
    it 'ranks the pentest procedure first and keeps the negated code-review clause out of the query' do
      hits = described_class.rank(request: request, catalog: catalog)
      names = hits.map { |hit| hit[:name] }
      expect(names.first).to eq('web-application-penetration-testing')
      expect(names).to include('pwn/reports/format/pdf')
      expect(names).not_to include('github-code-review', 'apple-reminders')
      expect(hits.first).to include(kind: :domain, prior: 1.0)
      expect(hits.find { |hit| hit[:name] == 'pwn/reports/format/pdf' }[:kind]).to eq(:module)
    end

    it 'drops negated clause words and expands the offensive domain vocabulary at half weight' do
      parsed = described_class.query_tokens(request: request)
      expect(parsed[:tokens]).not_to include('source', 'code', 'review')
      expect(parsed[:tokens]).to include('vulnerability', 'owasp', 'pdf')
      expect(parsed[:expanded]).to include('penetration', 'wstg')
      expect(parsed[:expanded]).not_to include('owasp') # already a request word
    end

    it 'returns nothing for requests that do not name a procedure' do
      expect(described_class.rank(request: 'what time is it', catalog: catalog)).to eq([])
      expect(described_class.rank(request: 'hello', catalog: catalog)).to eq([])
      expect(described_class.rank(request: '', catalog: catalog)).to eq([])
    end

    it 'finds a module card by its joined module name' do
      names = described_class.rank(request: 'Run nmap against 10.0.0.0/24 and list open services', catalog: catalog).map { |hit| hit[:name] }
      expect(names).to include('pwn/scan/nmap_it')
      expect(names).not_to include('apple-reminders')
    end

    it 'reweights hits with mission-outcome priors of the request class' do
      4.times do |i|
        record(klass: 'act/pwn+http', skills: %w[web-application-penetration-testing], success: i.zero?)
      end
      2.times { record(klass: 'act/pwn+http', skills: %w[pwn/reports/format/pdf], success: true) }
      priors = described_class.priors(request_class: 'act/pwn+http')
      expect(priors['web-application-penetration-testing']).to be < 1.0
      expect(priors['pwn/reports/format/pdf']).to be > 1.0
      hit = described_class.rank(request: request, catalog: catalog, request_class: 'act/pwn+http').find { |h| h[:name] == 'web-application-penetration-testing' }
      expect(hit[:prior]).to eq(priors['web-application-penetration-testing'])
      expect(hit[:score]).to be < hit[:lexical]
      expect(described_class.priors(request_class: '')).to eq({})
    end
  end

  describe '.load' do
    it 'builds a budgeted TASK SKILLS block, keeps the procedure sections, and notes the names for the ledger' do
      loaded = described_class.load(request: request, catalog: catalog, budget_bytes: 2_400, top_k: 2, module_k: 1)
      expect(loaded[:loaded]).to eq(%w[web-application-penetration-testing pwn/reports/format/pdf])
      expect(described_class.loaded).to eq(loaded[:loaded])
      block = loaded[:block]
      expect(block).to start_with('TASK SKILLS (loaded for this request')
      expect(block).to include('## web-application-penetration-testing (domain, match')
      expect(block).to include('## Procedure', 'Prove each finding with one request/response pair')
      expect(block).to include('## pwn/reports/format/pdf (module, match')
      expect(block).to include('[trimmed: skills_recall / skill_view pwn/reports/format/pdf for the rest]')
      expect(loaded[:trimmed]).to include('pwn/reports/format/pdf')
      expect(block.bytesize).to be < 3_400
      expect(block).not_to include('allowed-tools:') # frontmatter never reaches the prompt
    end

    it 'loads nothing and notes nothing for a request without a matching skill' do
      loaded = described_class.load(request: 'what time is it', catalog: catalog)
      expect(loaded).to include(block: '', loaded: [], trimmed: [])
      expect(described_class.loaded).to eq([])
    end
  end

  describe '.review_candidates' do
    it 'names skills that keep riding on failed missions of the class' do
      3.times { record(klass: 'act/pwn', skills: %w[stale-skill], success: false) }
      3.times { record(klass: 'act/pwn', skills: %w[good-skill], success: true) }
      rows = described_class.review_candidates(request_class: 'act/pwn')
      expect(rows.map { |row| row[:name] }).to eq(%w[stale-skill])
      expect(rows.first).to include(n: 3, ok: 0, rate: 0.0, baseline: 0.5)
      expect(described_class.review_candidates(request_class: 'act/other')).to eq([])
    end
  end

  describe '.tokens' do
    it 'lower-cases, drops stop words and stems lightly' do
      expect(described_class.tokens(text: 'The vulnerabilities were reviewed; testing APIs and binaries!')).to eq(%w[vulnerability review test api binary])
    end
  end
end
