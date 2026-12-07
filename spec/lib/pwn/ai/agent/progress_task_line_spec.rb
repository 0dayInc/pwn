# frozen_string_literal: true

require 'spec_helper'

# TASK rows are a rendering of the host-owned Progress ledger: the checklist
# is the completion contract judged against the world, "now:" is the batch
# about to run (or the model's own first thought), and a row prints only when
# that rendering changed. Nothing here closes a clause from tool counts or
# words in a tool result.
describe PWN::AI::Agent::Progress, 'task_line' do
  include_context 'pwn tmp sandbox'

  let(:workdir) { Dir.mktmpdir('task-line') }
  let(:report) { File.join(workdir, 'sb', 'pentest-report.pdf') }
  let(:request) { "Analyze the web app at http://127.0.0.1 for vulnerabilities. Once complete, write a PDF report to #{report}" }
  let(:ok) { '{"success":true,"result":{"stdout":"HTTP/1.1 200 OK","exit":0}}' }

  before { described_class.begin!(request: request) }
  after do
    described_class.reset!
    FileUtils.rm_rf(workdir)
  end

  def shell(command)
    { name: 'shell', args: { 'command' => command } }
  end

  it 'builds the checklist from the request: deliverable on disk, findings recorded, request hosts probed' do
    labels = described_class.checklist.map { |c| [c[:label], c[:done]] }
    expect(labels).to eq([["PDF #{report} absent", false], ['findings recorded: 0', false], ['127.0.0.1 not yet probed', false]])
  end

  it 'prints a row for the first batch and stays silent while nothing in the rendering changes' do
    first = described_class.task_line(tools: [shell('curl -s http://127.0.0.1/'), shell('whatweb http://127.0.0.1')])
    expect(first).to start_with('0/3 done — ')
    expect(first).to include("PDF #{report} absent", 'findings recorded: 0', '127.0.0.1 not yet probed')
    expect(first).to include('now: HTTP requests to 127.0.0.1, whatweb against 127.0.0.1')
    expect(described_class.task_line(tools: [shell('curl -s http://127.0.0.1/login'), shell('whatweb http://127.0.0.1/login')])).to be_nil
    expect(described_class.current[:task][:rows]).to eq(1)
    row = described_class.task_line(tools: [shell('curl -s http://127.0.0.1/login')])
    expect(row).to end_with('now: HTTP requests to 127.0.0.1')
  end

  it 'flips a clause only on a world event and prints the row that shows it' do
    described_class.task_line(tools: [shell('curl -s http://127.0.0.1/')])
    described_class.note!(name: 'shell', args: { 'command' => 'curl -s http://127.0.0.1/' }, result: ok)
    row = described_class.task_line(tools: [shell('curl -s http://127.0.0.1/api')])
    expect(row).to start_with('1/3 done — ')
    expect(row).not_to include('not yet probed')

    FileUtils.mkdir_p(File.dirname(report))
    File.write(report, '%PDF-1.4 fixture')
    described_class.note!(name: 'finding_record', args: { 'title' => 'IDOR on /api/accounts' }, result: '{"success":true,"result":{"id":"f1","claimed_severity":"high"}}')
    row = described_class.task_line(tools: [shell('curl -s http://127.0.0.1/api')])
    expect(row).to eq("3/3 done — PDF #{report} written, findings recorded: 1, 127.0.0.1 probed — now: HTTP requests to 127.0.0.1")
  end

  it 'uses the first sentence of the model thinking as "now:" exactly once' do
    described_class.note_thinking!(text: "The login form posts JSON. I should try SQL injection next.\nMore detail here.")
    row = described_class.task_line(tools: [shell('curl -s -d x http://127.0.0.1/login')])
    expect(row).to include('now: The login form posts JSON')
    expect(row).not_to include('SQL injection next')
    described_class.note!(name: 'shell', args: { 'command' => 'curl -s http://127.0.0.1/' }, result: ok)
    row = described_class.task_line(tools: [shell('curl -s http://127.0.0.1/')])
    expect(row).to include('now: HTTP requests to 127.0.0.1')
  end

  it 'renders harness decisions as redirected rows and does not repeat the same decision' do
    deny = '{"success":false,"error":"out_of_scope: http://10.9.9.9/","code":"SCOPE_DENY","violating":["http://10.9.9.9/"]}'
    row = described_class.task_line(decision: deny)
    expect(row).to include('redirected: SCOPE_DENY: out_of_scope: http://10.9.9.9/')
    expect(described_class.task_line(decision: deny)).to be_nil
    expect(described_class.task_line(decision: "#{deny}\n[pwn-ai/mistakes] seen 2x")).to be_nil
    other = '{"success":false,"error":"paging loop","code":"PAGING_LOOP","source":"/tmp/sb/session_dump.txt","pages_read":6}'
    expect(described_class.task_line(decision: other)).to include('redirected: paging loop on session_dump.txt after 6 pages → artifact_grep or a script over the file')
  end

  it 'closes with a final row that counts the tools that ran' do
    described_class.note!(name: 'shell', args: { 'command' => 'id' }, result: ok)
    described_class.note!(name: 'shell', args: { 'command' => 'uname -a' }, result: ok)
    described_class.note!(name: 'memory_recall', args: { 'query' => 'webapp' }, result: '{"success":true,"result":[]}')
    row = described_class.task_line(final: true)
    expect(row).to include('0/3 done — ', 'finished after 3 tool calls (shell×2, memory_recall×1)')
    expect(described_class.task_line(final: true)).to include('finished after 3 tool calls')
  end

  describe 'shell phrasing' do
    def now_for(*commands)
      described_class.task_line(tools: commands.map { |c| shell(c) }).to_s[/now: (.*)\z/, 1]
    end

    it 'names hosts through shell variables and ignores cd/export/echo feeders and assignments' do
      phrase = now_for("B=http://127.0.0.1\ncd /tmp && for p in api login; do curl -s \"$B/$p\" -o /dev/null -w '%%{http_code}\\n'; done")
      expect(phrase).to eq('HTTP requests to 127.0.0.1')
    end

    it 'never carries a credential-looking assignment into the row' do
      phrase = now_for("ALICE='s%3Aabc.def.secretvalue'\ncurl -s -b \"session=$ALICE\" http://127.0.0.1/account | tee /tmp/alice.txt")
      expect(phrase).to eq('HTTP requests to 127.0.0.1, write /tmp/alice.txt')
      expect(phrase).not_to include('secretvalue', 'ALICE')
    end

    it 'folds heredocs, continuations and loops into what actually runs' do
      phrase = now_for("python3 - <<'PY'\nimport requests\nfor i in range(3):\n    print(i)\nPY", "curl -sS --max-time 8 \\\n  -d '{\"a\":1}' \\\n  http://127.0.0.1/api/login")
      expect(phrase).to eq('python3 script, HTTP requests to 127.0.0.1')
    end

    it 'groups identical phrases and describes reads, greps and scanners in English' do
      phrase = now_for('cat /etc/hosts', 'cat /etc/passwd', "grep -nE 'api/|ajax' /tmp/dump.txt", 'nmap -sV -p- 127.0.0.1')
      expect(phrase).to eq('read /etc/hosts, /etc/passwd, search with grep in /tmp/dump.txt, nmap against 127.0.0.1')
    end
  end

  describe 'tool phrasing' do
    it 'describes paging by offset and length, artifact greps, recalls and engagement opens' do
      read = { name: 'artifact_read', args: { 'path' => '/tmp/sb/session_dump.txt', 'offset' => 24_000, 'length' => 12_000 } }
      expect(described_class.task_line(tools: [read])).to include('now: read session_dump.txt page 3')
      described_class.note!(name: 'artifact_read', args: read[:args], result: '{"success":true,"result":{"bytes":12000,"total_bytes":51748,"next_offset":36000,"eof":false}}')
      read2 = { name: 'artifact_read', args: read[:args].merge('offset' => 36_000) }
      # Paging the same source is one activity: the next page never prints a new row...
      expect(described_class.task_line(tools: [read2])).to be_nil
      # ...but the phrase itself follows the offsets and the total the last page reported.
      phrase = described_class.send(:tool_phrases, tool: described_class.send(:normalize_tool, tool: read2), ledger: described_class.current)
      expect(phrase).to eq([['read', 'session_dump.txt page 4/5']])
      grep = { name: 'artifact_grep', args: { 'path' => '/tmp/sb/session_dump.txt', 'pattern' => 'api/|Api/' } }
      expect(described_class.task_line(tools: [grep])).to include('now: grep session_dump.txt for "api/|Api/"')
      recall = { name: 'memory_recall', args: { 'query' => 'webapp admin' } }
      expect(described_class.task_line(tools: [recall])).to include('now: recall "webapp admin"')
      open = { name: 'engagement_open', args: { 'name' => 'sb-blackbox', 'scope_domains' => ['127.0.0.1'], 'scope_cidrs' => ['127.0.0.1/32'] } }
      expect(described_class.task_line(tools: [open])).to include('now: open engagement sb-blackbox (scope 127.0.0.1 127.0.0.1/32)')
    end
  end

  it 'never closes a clause from counts or result words' do
    50.times do |i|
      described_class.note!(name: 'shell', args: { 'command' => "ls /tmp/#{i}" }, result: '{"success":true,"result":{"stdout":"report.pdf written, finding recorded, 127.0.0.1 probed","exit":0}}')
    end
    expect(described_class.checklist.map { |c| c[:done] }).to eq([false, false, false])
    expect(described_class.task_line(final: true)).to start_with('0/3 done')
  end
end
