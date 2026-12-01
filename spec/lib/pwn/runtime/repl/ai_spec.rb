# frozen_string_literal: true

require 'spec_helper'

describe PWN::Runtime::REPL::AI do
  it 'should display information for authors' do
    authors_response = PWN::Runtime::REPL::AI
    expect(authors_response).to respond_to :authors
  end

  it 'should display information for existing help method' do
    help_response = PWN::Runtime::REPL::AI
    expect(help_response).to respond_to :help
  end

  it 'registers the pwn-ai Pry command' do
    expect(described_class).to respond_to :add_commands
    described_class.add_commands
    expect(Pry::Commands.find_command('pwn-ai')).not_to be_nil
  end

  it 'presents nested command records without Ruby or JSON serialization noise' do
    result = { jobs: [{ id: 'job-1', active: false, result: nil, tags: [], metadata: {} }] }
    expect(PWN::Runtime::REPL.pwn_ai_result_text(value: result)).to eq(
      "jobs:\n  1.\n    id: job-1\n    active: false\n    result: null\n    tags: []\n    metadata: {}"
    )
  end

  it 'decodes root JSON only and preserves multiline, escaped, empty and mixed values' do
    value = { 'text' => "one\n\"two\"\\three\n", 'code' => '{"raw":true}', 'mixed' => [nil, false, 0, '', 'false', [], {}, ['x']] }
    before = Marshal.dump(value)
    text = PWN::Runtime::REPL.pwn_ai_result_text(value: JSON.generate(value))
    expect(text).to include("text: |\n  one\n  \"two\"\\three\n  ", 'code: {"raw":true}', '1. null', '2. false', '3. 0', '4. ""', '5. "false"', '6. []', '7. {}', "8.\n    1. x")
    expect(Marshal.dump(value)).to eq(before)
    ['```json\n{"a":1}\n```', '{invalid', 'prefix {"a":1}', 'false', '"a"'].each do |raw|
      expect(PWN::Runtime::REPL.pwn_ai_result_text(value: raw)).to eq(raw)
    end
    expect(PWN::Runtime::REPL.pwn_ai_result_text(value: '[false,null,{}]')).to eq("1. false\n2. null\n3. {}")
  end

  it 'queues a complete command event instead of one notice per printed line' do
    queue = Queue.new
    output = PWN::Runtime::REPL::AIConsole::EventIO.new(queue)
    PWN::Runtime::REPL.pwn_ai_print_result(value: { a: false, b: nil }, output: output)
    expect(queue.pop).to eq([:command, "a: false\nb: null"])
    expect(queue).to be_empty
  end

  it 'makes empty root command results visible instead of dropping them' do
    { nil => 'null', false => 'false', [] => '[]', {} => '{}', '' => '""', " \n" => '" \\n"' }.each do |value, expected|
      expect(PWN::Runtime::REPL.pwn_ai_result_text(value: value)).to eq(expected)
    end
  end

  it 'redacts secret fields before multiline layout without mutating machine results' do
    record = { account: { password: "first-secret\nsecond-secret", client_secret: 'fixture-credential' }, enabled: false }
    original = Marshal.dump(record)
    [record, JSON.generate(record)].each do |value|
      shown = PWN::Runtime::REPL.pwn_ai_result_text(value: value)
      expect(shown).to include('password: [REDACTED:password:', 'client_secret: [REDACTED:client_secret:', 'enabled: false')
      expect(shown).not_to include('first-secret', 'second-secret', 'fixture-credential')
    end
    expect(Marshal.dump(record)).to eq(original)
  end
end

describe 'buffered line-mode mission delivery' do
  include_context 'pwn tmp sandbox'

  it 'delivers tool events while the provider is still blocked' do
    input, input_writer = IO.pipe
    reader, original_writer = IO.pipe
    original_writer.autoclose = false
    writer = PWN::AI::Agent::MissionNamespace.io(original_writer.fileno)
    expect(writer.sync).to be(false)
    allow(PWN::AI::Agent::MissionNamespace).to receive(:io).with(4).and_return(writer)
    allow(PWN::AI::Agent::MissionNamespace).to receive(:io).with(0).and_return(input)
    entered = Queue.new
    release = Queue.new
    allow(PWN::AI::Agent::Loop).to receive(:run) do |opts|
      opts[:on_tool].call('fixture-tool', 'fixture-argument', 'fixture-result')
      entered << true
      release.pop
      'final answer'
    end
    Dir.chdir(@tmp) do
      worker = Thread.new do
        PWN::Runtime::REPL.pwn_ai_mission_entry(operation: :steerable, config: {}, options: { request: 'fixture' })
      end
      Timeout.timeout(5) { entered.pop }
      expect(reader.wait_readable(0.5)).not_to be_nil, 'tool event remained buffered until mission completion'
      event = JSON.parse(reader.read_nonblock(16_384))
      expect(event).to eq('event' => 'tool', 'args' => %w[fixture-tool fixture-argument fixture-result])
    ensure
      release << true
      worker&.join(5)
      worker&.kill if worker&.alive?
      worker&.join
    end
  ensure
    [input, input_writer, reader, writer].compact.each { |io| io.close unless io.closed? }
  end
end

describe 'menu command result routes' do
  include_context 'pwn tmp sandbox'

  let(:pry) { Pry.new }
  let(:record) { { fixture: 'offline', enabled: false, missing: nil, rows: [{ id: 'sample', labels: [] }] } }

  it 'leases activation, transfers resume ownership and releases on leaving AI mode' do
    first = PWN::Runtime::REPL.pwn_ai_activation_session(pry: pry)
    expect(PWN::AI::Sessions.active?(session_id: first[:id])).to be(true)
    other = PWN::AI::Sessions.create
    PWN::Runtime::REPL.pwn_ai_run_sessions(pry: pry, args: ['resume', other[:id]])
    expect(PWN::AI::Sessions.active?(session_id: first[:id])).to be(false)
    expect(PWN::AI::Sessions.active?(session_id: other[:id])).to be(true)
    PWN::Runtime::REPL.leave_special_mode!(pry: pry)
    expect(PWN::AI::Sessions.active?(session_id: other[:id])).to be(false)
  ensure
    PWN::AI::Sessions.deactivate(lease: pry.config.pwn_ai_session_lease)
  end

  it 'rejects the removed alias and session prefix collisions without switching' do
    pry.config.pwn_ai_session_id = 'unchanged'
    ['/session', '/session list', '/session resume name', '/sessions-extra resume name', '/sessions/resume name'].each do |line|
      expect(PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: line, pry: pry)).to be(false)
      expect(pry.config.pwn_ai_session_id).to eq('unchanged')
    end
    expect { PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: '/help', pry: pry) }.to output(a_string_including('/sessions resume').and(a_string_matching(%r{\A(?!.*?/session(?:\s|$))}m))).to_stdout
  end

  it 'resumes by exact Unicode title or id through plural commands and lists both fields' do
    session = PWN::AI::Sessions.create(id: '20200101_010203_abcdef13', title: 'Café  "login" repair')
    File.write(File.join(PWN::AI::Sessions.sessions_dir, '20200101_010203_abcdef13.meta.json'), JSON.generate(title: 'Café  "login" repair', title_source: 'summary', summary: 'Reviewed the login repair.', summary_turns: 1))
    ['/sessions resume Café  "login" repair', '/sessions resume \'Café  "login" repair\'', '/sessions resume 20200101_010203_abcdef13', '　/sessions　resume　Café  "login" repair　'].each do |line|
      pry.config.pwn_ai_session_id = 'before'
      expect(PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: line, pry: pry)).to be(true)
      expect(pry.config.pwn_ai_session_id).to eq(session[:id])
    end
    ['/sessions list'].each do |line|
      expect { PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: line, pry: pry) }.to output(a_string_including('id: 20200101_010203_abcdef13', 'title: Café  "login" repair')).to_stdout
    end
  end

  it 'renders real dependency paths in the sessions command without hiding the session' do
    allow(Dir).to receive(:home).and_return(@tmp)
    id = '20200101_010203_abcdef12'
    PWN::AI::Sessions.create(id: id)
    dependency = File.join(Dir.home, '.pwn', 'learning.jsonl')
    FileUtils.mkdir_p(File.dirname(dependency))
    File.write(dependency, JSON.generate(session_id: id))
    expect { PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: '/sessions list', pry: pry) }.to output(a_string_including("id: #{id}", 'dependencies:', 'referenced by', dependency)).to_stdout
    PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: "/sessions resume #{id}", pry: pry)
    expect(pry.config.pwn_ai_session_id).to eq(id)
  end

  it 'lists and resumes the same seven-word legacy title with stable id fallback on collisions' do
    title = 'One two three four five six seven'
    PWN::AI::Sessions.create(id: '20200101_010203_abcdef14')
    File.write(File.join(PWN::AI::Sessions.sessions_dir, '20200101_010203_abcdef14.meta.json'), JSON.generate(title: "#{title} eight nine", title_source: 'summary', summary: 'Summarized the prior conversation.', summary_turns: 1))
    expect { PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: '/sessions list', pry: pry) }.to output(a_string_including("title: #{title}\n")).to_stdout
    PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: "/sessions resume '#{title}'", pry: pry)
    expect(pry.config.pwn_ai_session_id).to eq('20200101_010203_abcdef14')
    PWN::AI::Sessions.create(id: 'capped_duplicate', title: "#{title} ten")
    expect { PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: "/sessions resume #{title}", pry: pry) }.to output(a_string_including('NOTICE', 'Ambiguous', '20200101_010203_abcdef14', 'capped_duplicate', '/sessions resume <ID>')).to_stdout
    expect(pry.config.pwn_ai_session_id).to eq('20200101_010203_abcdef14')
    PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: '/sessions resume capped_duplicate', pry: pry)
    expect(pry.config.pwn_ai_session_id).to eq('capped_duplicate')
  end

  it 'does not switch sessions for missing or duplicate titles' do
    %w[duplicate_a duplicate_b].each { |id| PWN::AI::Sessions.create(id: id, title: 'Same title') }
    pry.config.pwn_ai_session_id = 'original'
    expect { PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: '/sessions resume Same title', pry: pry) }.to output(a_string_including('NOTICE', 'Ambiguous', 'duplicate_a', 'duplicate_b', '/sessions resume <ID>')).to_stdout
    expect(pry.config.pwn_ai_session_id).to eq('original')
    expect { PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: '/sessions resume absent', pry: pry) }.to output(a_string_including('not found')).to_stderr
    expect(pry.config.pwn_ai_session_id).to eq('original')
  end

  it 'keeps the current provisional session in both command routes without summary provenance' do
    allow(Dir).to receive(:home).and_return(@tmp)
    sid = PWN::AI::Sessions.create[:id]
    PWN::AI::Sessions.provisional_title(session_id: sid, request: 'Investigate certificate chain')
    pry.config.pwn_ai_session_id = sid
    expect { PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: '/sessions list', pry: pry) }.to output(a_string_including("id: #{sid}", 'active: true', 'title: Investigate certificate chain')).to_stdout
    PWN::Runtime::REPL::AI.add_commands
    allow(Pry).to receive(:history).and_return(Pry::History.new(file_path: File.join(@tmp, 'active_history')))
    output = StringIO.new
    legacy = Pry.new(output: output, quiet: true)
    legacy.config.pwn_ai_session_id = sid
    legacy.eval('pwn-ai-sessions list')
    expect(output.string).to include("id: #{sid}", 'active: true', 'title: Investigate certificate chain')
    expect(PWN::AI::Sessions.title_status(session_id: sid)[:is_summarized]).to be(false)
  end

  it 'preserves the configured Pry output stream for legacy command aliases' do
    PWN::Runtime::REPL::AI.add_commands
    allow(Pry).to receive(:history).and_return(Pry::History.new(file_path: File.join(@tmp, 'alias_history')))
    allow(PWN::AI::Memory).to receive(:recall).and_return(record)
    allow(PWN::AI::Sessions).to receive_messages(catalog: record, stats: record)
    allow(PWN::AI::Cron).to receive_messages(list: record, run: record)
    ['pwn-ai-memory list', 'pwn-ai-memory recall fixture', 'pwn-ai-sessions list', 'pwn-ai-sessions stats', 'pwn-ai-cron list', 'pwn-ai-cron run fixture'].each do |line|
      output = StringIO.new
      Pry.new(output: output, quiet: true).eval(line)
      expect(output.string).to include("fixture: offline\nenabled: false\nmissing: null")
    end
  end

  it 'formats the complete created cron job rather than interpolating its Hash into prose' do
    allow(PWN::AI::Cron).to receive(:create).and_return(record)
    expect { PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: '/cron create hourly fixture', pry: pry) }.to output(/created:\n  fixture: offline\n  enabled: false\n  missing: null/).to_stdout
    PWN::Runtime::REPL::AI.add_commands
    allow(Pry).to receive(:history).and_return(Pry::History.new(file_path: File.join(@tmp, 'create_history')))
    output = StringIO.new
    Pry.new(output: output, quiet: true).eval('pwn-ai-cron create hourly fixture')
    expect(output.string).to include("created:\n  fixture: offline\n  enabled: false\n  missing: null")
  end

  {
    '/cron' => ['PWN::AI::Cron', :list],
    '/cron list' => ['PWN::AI::Cron', :list],
    '/cron run fixture' => ['PWN::AI::Cron', :run],
    '/sessions' => ['PWN::AI::Sessions', :catalog],
    '/sessions list' => ['PWN::AI::Sessions', :catalog],
    '/sessions stats' => ['PWN::AI::Sessions', :stats],
    '/memory' => ['PWN::AI::Memory', :recall],
    '/memory list' => ['PWN::AI::Memory', :recall],
    '/memory recall fixture' => ['PWN::AI::Memory', :recall],
    '/learning' => ['PWN::AI::Agent::Learning::Learning', :outcomes],
    '/learning list' => ['PWN::AI::Agent::Learning::Learning', :outcomes],
    '/learning list --conflicted' => ['PWN::AI::Agent::Learning::Learning', :list_conflicted],
    '/learning list conflicted' => ['PWN::AI::Agent::Learning::Learning', :list_conflicted],
    '/learning requeue' => ['PWN::AI::Agent::Learning::Learning', :requeue_conflicted]
  }.each do |line, (namespace, method)|
    it "formats #{line} through the submitted slash router" do
      allow(Object.const_get(namespace)).to receive(method).and_return(record)
      heading = ['/sessions', '/sessions list'].include?(line) ? "Session dependencies: referenced by these files; text mentions are not links.\n" : ''
      expect { PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: line, pry: pry) }.to output("#{heading}fixture: offline\nenabled: false\nmissing: null\nrows:\n  1.\n    id: sample\n    labels: []\n").to_stdout
    end
  end

  %w[list backends current status ping tools connect disconnect close use].each do |action|
    ['', 'fixture '].each do |backend|
      it "formats /mcp #{backend}#{action} without modifying the broker result" do
        allow(PWN::AI::MCP).to receive(:backends).and_return([{ name: 'fixture' }])
        allow(PWN::AI::MCP).to receive(:invoke).and_return(record)
        expect { PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: "/mcp #{backend}#{action}", pry: pry) }.to output(/fixture: offline\nenabled: false\nmissing: null/).to_stdout
        expect(record[:enabled]).to be(false)
      end
    end
  end

  ['list tools fixture', 'call tool {"option":"5.10"}', 'fixture call tool {"option":"5.10"}', 'fixture'].each do |args|
    it "formats /mcp #{args} including serialized object and array responses" do
      allow(PWN::AI::MCP).to receive(:backends).and_return([{ name: 'fixture' }])
      allow(PWN::AI::MCP).to receive(:invoke).and_return(JSON.generate([record]))
      expect { PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: "/mcp #{args}", pry: pry) }.to output(/1\.\n  fixture: offline\n  enabled: false/).to_stdout
    end
  end

  (PWN::Runtime::REPL::AIConsoleCommands::SWARM - %w[dashboard help]).each do |action|
    it "formats /swarm #{action} through curses and legacy presentation without changing execution" do
      controller = instance_double(PWN::Runtime::REPL::AISwarm::Controller)
      allow(controller).to receive(:execute).and_return(record)
      pry.config.pwn_ai_swarm = controller
      expect { PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: "/swarm #{action}", pry: pry) }.to output(/fixture: offline\nenabled: false/).to_stdout
      console = PWN::Runtime::REPL::AIConsole::Console.new(pry: pry, input: StringIO.new, curses: Curses, getch: nil)
      console.instance_variable_set(:@swarm, controller)
      console.run_swarm("/swarm #{action}")
      expect(console.instance_variable_get(:@timeline).last.take(2)).to eq([:command, PWN::Runtime::REPL.pwn_ai_result_text(value: record)])
    end
  end

  it 'keeps existing skills, model catalogs, help and MCP help human text intact' do
    stub_const('PWN::AI::Skills', { 'fixture-skill' => 'body' })
    expect { PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: '/skills list', pry: pry) }.to output("fixture-skill\n").to_stdout
    expect { PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: '/skills recall fixture', pry: pry) }.to output("fixture-skill\n").to_stdout
    allow(PWN::Runtime::REPL).to receive(:pwn_ai_engines).and_return(['fixture'])
    expect { PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: '/model list', pry: pry) }.to output(%r{pwn-ai /model}).to_stdout
    expect { PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: '/help', pry: pry) }.to output(/pwn-ai commands:/).to_stdout
    allow(PWN::AI::MCP).to receive_messages(backends: [{ name: 'fixture' }], current: 'fixture', invoke: { backends: [{ name: 'fixture', constant: 'Offline' }] })
    expect { PWN::Runtime::REPL.pwn_ai_dispatch_slash!(request: '/mcp help', pry: pry) }.to output(/\* fixture  Offline/).to_stdout
  end
end
