# frozen_string_literal: true

require 'spec_helper'
require 'stringio'
require 'pry'

describe 'buffered mission event delivery' do
  include_context 'pwn tmp sandbox'

  it 'publishes the assistant event before a blocked title refresh on a reopened descriptor' do
    input, input_writer = IO.pipe
    reader, original_writer = IO.pipe
    commands, command_writer = IO.pipe
    command_writer.close
    original_writer.autoclose = false
    writer = PWN::AI::Agent::MissionNamespace.io(original_writer.fileno)
    expect(writer.sync).to be(false)
    entered = Queue.new
    release = Queue.new
    pry = Pry.new
    controller = PWN::Runtime::REPL::AIConsole::Console.new(pry: pry, input: input, curses: nil, getch: nil)
    allow(PWN::AI::Sessions).to receive(:provisional_title).and_return(nil)
    allow(PWN::AI::Agent::Loop).to receive(:run).and_return('answer before title')
    allow(PWN::AI::Sessions).to receive(:refresh_title) do
      entered << true
      release.pop
      { id: 'buffered-session', title: 'Finished title' }
    end
    previous = [$stdin, $stdout, $stderr]
    Dir.chdir(@tmp) do
      worker = Thread.new do
        controller.send(:mission_request_child, { request: 'fixture', generation: 'generation', session_id: 'buffered-session', title_config: {} }, writer, commands)
      end
      Timeout.timeout(5) { entered.pop }
      expect(worker).to be_alive
      ready = reader.wait_readable(0.5)
      expect(ready).not_to be_nil, 'assistant event remained buffered while title refresh was blocked'
      rows = reader.read_nonblock(16_384).lines.map { |line| JSON.parse(line) }
      expect(rows).to include(['generation', 'assistant', 'answer before title'])
      expect(rows).not_to include(['generation', 'session_title', { 'id' => 'buffered-session', 'title' => 'Finished title' }])
    ensure
      release << true
      worker&.join(5)
      worker&.kill if worker&.alive?
      worker&.join
    end
  ensure
    $stdin, $stdout, $stderr = previous if previous
    [input, input_writer, reader, writer, commands, command_writer].compact.each { |io| io.close unless io.closed? }
  end
end

describe 'exact memory review in an interactive mission' do
  include_context 'pwn tmp sandbox'

  let(:pry) { Pry.new }
  let(:proposal) { { key: 'fixture.key', value: "  note\n\t\"界\"\u007f\u202e  ", category: 'preference' }.freeze }

  before do
    @input, @sender = IO.pipe
    @console = PWN::Runtime::REPL::AIConsole::Console.new(pry: pry, input: @input, curses: nil, getch: nil)
    @history = []
    allow(Pry).to receive(:history).and_return(@history)
    allow(PWN::AI::Sessions).to receive_messages(provisional_title: nil, refresh_title: nil)
    @console.instance_variable_set(:@verbose, false)
  end

  after do
    @console.stop_worker
    [@input, @sender, @console.instance_variable_get(:@tool_input)].compact.each { |io| io.close unless io.closed? }
  end

  def timeline
    @console.instance_variable_get(:@timeline).map { |row| row[1] }
  end

  def await_ticket(except: nil)
    ticket = nil
    Timeout.timeout(5) do
      loop do
        @console.drain
        ticket = timeline.filter_map { |text| text[%r{/memory approve ([0-9a-f]+)}, 1] }.last
        break if (ticket && ticket != except) || !@console.busy?

        sleep 0.01
      end
    end
    expect(ticket).not_to be_nil, "no memory review prompt: #{timeline.inspect}"
    expect(ticket).not_to eq(except)
    ticket
  end

  def enter(line)
    @console.instance_variable_get(:@editor).replace(line)
    @console.handle("\n")
  end

  def finish
    Timeout.timeout(5) do
      while @console.busy?
        @console.drain
        sleep 0.01
      end
    end
  end

  it 'keeps tool input and JSON-looking steering separate from ticketed decisions' do
    fields = proposal
    allow(PWN::AI::Agent::Loop).to receive(:run) do |opts|
      approved = Thread.current[:pwn_review_memory].call(fields)
      begin
        opts[:steering].checkpoint(messages: [])
      rescue PWN::AI::Agent::Loop::Steering::Restart => e
        "#{approved.inspect} | #{e.instructions.join} | #{$stdin.gets.chomp}"
      end
    end
    Dir.chdir(@tmp) do
      @console.start_request('wait for an operator')
      ticket = await_ticket
      generation = @console.instance_variable_get(:@mission_generation)
      control = @console.instance_variable_get(:@control)
      frame = { type: 'memory_decision', generation: generation, ticket: ticket, decision: 'approve' }
      enter("/input /memory approve #{ticket}")
      enter("/steer #{JSON.generate(frame)}")
      control.memory_decision('prior mission', ticket, 'approve')
      control.memory_decision(generation, ticket, 'unknown')
      events = @console.instance_variable_get(:@events)
      events << [:memory_review_closed, ticket, 'prior mission']
      events << [:notice, JSON.generate(frame), generation]
      @console.drain
      enter("/memory decline #{ticket}")
      finish
      expect(timeline).to include("false | #{JSON.generate(frame)} | /memory approve #{ticket}")
    end
  end

  def only_child(pid)
    children = File.read("/proc/#{pid}/task/#{pid}/children").split
    expect(children.size).to eq(1)
    Integer(children.first)
  end

  def fd_targets(pid)
    dir = "/proc/#{pid}/fd"
    Dir.children(dir).filter_map do |fd|
      File.readlink("#{dir}/#{fd}")
    rescue Errno::ENOENT # a transient descriptor (e.g. Dir.children itself)
      nil
    end
  end

  it 'keeps the decision writer out of prepared supervisors, init, workers and sibling missions' do
    namespace = PWN::AI::Agent::MissionNamespace
    fields = proposal
    reader_inode = PWNTestPipeQueue.new
    allow(PWN::AI::Agent::Loop).to receive(:run) do
      reader_inode << namespace.io(6).stat.ino
      worker = fork { exit!($stdin.gets ? 0 : 1) }
      decision = Thread.current[:pwn_review_memory].call(fields)
      Process.wait(worker)
      "decision: #{decision}"
    end
    Dir.chdir(@tmp) do
      @console.start_request('check descriptor ownership')
      ticket = await_ticket
      reader = "socket:[#{Timeout.timeout(5) { reader_inode.pop }}]"
      control = @console.instance_variable_get(:@control).instance_variable_get(:@io)
      writer = "socket:[#{control.stat.ino}]"
      supervisor = @console.instance_variable_get(:@mission).instance_variable_get(:@pid)
      init = only_child(supervisor)
      sibling = namespace.new { sleep }
      sibling_pid = sibling.instance_variable_get(:@pid)

      expect(fd_targets(Process.pid)).to include(writer)
      expect(fd_targets(Process.pid)).not_to include(reader)
      expect(fd_targets(init)).to include(reader)
      [supervisor, init, only_child(init), sibling_pid, only_child(sibling_pid)].each do |pid|
        expect(fd_targets(pid)).not_to include(writer)
      end
      enter('/input done')
      enter("/memory decline #{ticket}")
      finish
      expect(timeline).to include('decision: false')
    ensure
      sibling&.close
    end
  end

  it 'also drops the writer before an owned-namespace closure runs' do
    namespace = PWN::AI::Agent::MissionNamespace
    allow(namespace).to receive(:owned).and_return(true)
    reader, writer = namespace.control_socket_pair
    target = "socket:[#{writer.stat.ino}]"
    mission = namespace.new(inherit_namespace: true) { exit!(!fd_targets(Process.pid).include?(target)) }
    mission.wait
    expect(mission.status).to be_success
    expect(writer).not_to be_closed
  ensure
    mission&.close
    [reader, writer].compact.each(&:close)
  end

  it 'declines on command EOF and does not wait for a later proposal on the closed channel' do
    fields = proposal
    allow(PWN::AI::Agent::Loop).to receive(:run) do
      review = Thread.current[:pwn_review_memory]
      "after EOF: #{review.call(fields).inspect}, #{review.call(fields).inspect}"
    end
    Dir.chdir(@tmp) do
      @console.start_request('wait for control channel EOF')
      await_ticket
      @console.instance_variable_get(:@control).close
      finish
      expect(timeline).to include('after EOF: false, false')
      expect(timeline.grep(%r{/memory approve }).length).to eq(1)
    end
  end

  it 'expires a lost review without treating silence as approval' do
    stub_const('PWN::Runtime::REPL::AIConsole::MemoryReview::WAIT_SECONDS', 0.05)
    fields = proposal
    allow(PWN::AI::Agent::Loop).to receive(:run) { "expired: #{Thread.current[:pwn_review_memory].call(fields).inspect}" }
    Dir.chdir(@tmp) do
      @console.start_request('wait without deciding')
      finish
      expect(timeline).to include('Memory review closed without a decision.', 'expired: false')
    end
  end

  it 'invalidates a pending ticket on cancellation before another mission starts' do
    fields = proposal
    allow(PWN::AI::Agent::Loop).to receive(:run) { "decision: #{Thread.current[:pwn_review_memory].call(fields).inspect}" }
    Dir.chdir(@tmp) do
      @console.start_request('cancel this review')
      old = await_ticket
      generation = @console.instance_variable_get(:@mission_generation)
      @console.handle("\u0003")
      expect(@console).not_to be_busy
      @console.start_request('different mission')
      current = await_ticket(except: old)
      @console.instance_variable_get(:@events) << [:memory_review_closed, current, generation]
      @console.drain
      enter("/memory approve #{old}")
      enter("/memory decline #{current}")
      finish
      expect(timeline.grep(/\Adecision:/)).to eq(['decision: false'])
    end
  end

  it 'does not block the UI or leave an ambiguous decision on a full command channel' do
    peer, writer = UNIXSocket.pair
    control = PWN::Runtime::REPL::AIConsole::MissionControl.new(writer)
    block = 'x' * 4096
    loop { break if writer.write_nonblock(block, exception: false) == :wait_writable }
    Timeout.timeout(1) { expect { control.memory_decision('mission', 'a' * 16, 'approve') }.to raise_error(IOError) }
    expect(writer).to be_closed
  ensure
    [peer, writer].compact.each { |io| io.close unless io.closed? }
  end

  it 'never offers a redaction-altered proposal and restores the prior reviewer after Loop.run' do
    fields = proposal.merge(value: 'password=fixture-only')
    allow(PWN::AI::Sessions).to receive(:provisional_title) do
      Thread.current[:pwn_review_memory] = :previous_reviewer
      nil
    end
    allow(PWN::AI::Agent::Loop).to receive(:run) { "sensitive: #{Thread.current[:pwn_review_memory].call(fields).inspect}" }
    allow(PWN::AI::Sessions).to receive(:refresh_title) do
      puts "restored: #{Thread.current[:pwn_review_memory] == :previous_reviewer}"
      nil
    end
    Dir.chdir(@tmp) do
      @console.start_request('refuse fields that cannot be shown exactly')
      finish
      expect(timeline).to include('sensitive: false', "restored: true\n")
      expect(timeline.join).not_to include('fixture-only', '/memory approve ', '[REDACTED')
    end
  end

  it 'does not arm a review that redaction at the display boundary would change' do
    fields = proposal
    allow(PWN::AI::Agent::Loop).to receive(:run) { "altered: #{Thread.current[:pwn_review_memory].call(fields).inspect}" }
    allow(PWN::Redaction).to receive(:redact).and_wrap_original do |original, value:|
      clean = original.call(value: value)
      clean.is_a?(String) && clean.include?('Review this one memory_remember write') ? clean.sub('fixture.key', '[REDACTED]') : clean
    end
    Dir.chdir(@tmp) do
      @console.start_request('refuse a changed review display')
      finish
      expect(timeline).to include('altered: false')
      expect(timeline.join).not_to include('/memory approve ', '[REDACTED]')
    end
  end

  it 'shows every escaped field in compact view and consumes one decision per proposal' do
    fields = proposal
    allow(PWN::AI::Agent::Loop).to receive(:run) do
      review = Thread.current[:pwn_review_memory]
      "decisions: #{review&.call(fields).inspect}, #{review&.call(fields).inspect}"
    end
    Dir.chdir(@tmp) do
      @console.start_request('two proposed writes')
      first = await_ticket
      visible = @console.timeline_rows(50).map { |row| row.last.delete_prefix('  ') }.join
      expect(visible).to include('"key": "fixture.key"', '"category": "preference"', '"value": "  note\\n\\t\\"\\u754c\\"\\u007f\\u202e  "', "/memory decline #{first}")
      enter("/memory approve #{first}")
      second = await_ticket(except: first)
      enter("/memory approve #{first}") # replay cannot approve the second proposal
      enter("/memory decline #{second}")
      finish
      expect(timeline).to include('decisions: true, false')
      enter("/memory approve #{second}") # not a slash command for an idle agent
      expect(@history).to be_empty
      @console.handle(:up)
      expect(@console.instance_variable_get(:@editor).text).to be_empty
    end
  end
end

describe 'tool input admission' do
  it 'rejects an oversized line without delivering any prefix to the tool' do
    reader, writer = IO.pipe
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: reader, curses: nil, getch: nil)
    console.instance_variable_set(:@tool_input, writer)
    console.send(:send_tool_input, "/input #{'x' * 4096}")
    expect(reader.read_nonblock(8192, exception: false)).to eq(:wait_readable)
    expect(console.instance_variable_get(:@timeline).last[1]).to include('not sent', '4096')
    console.send(:send_tool_input, '/input accepted')
    expect(reader.read_nonblock(8192)).to eq("accepted\n")
  ensure
    [reader, writer].compact.each { |io| io.close unless io.closed? }
  end
end

describe 'terminal decoder EOF' do
  ["\e", "\e[", "\e[13;"].each do |prefix|
    it "drains truncated escape prefix #{prefix.inspect} before reporting EOF" do
      source, writer = IO.pipe
      keyboard = PWN::Runtime::REPL::AIConsole::Keyboard.new(source)
      writer.write(prefix)
      writer.close
      keys = Array.new(prefix.bytesize + 3) { keyboard.call }.compact
      expect(keys.last).to eq(:eof)
      expect(keys.grep(String).join).to eq(prefix)
    ensure
      [source, writer].compact.each { |io| io.close unless io.closed? }
    end
  end

  it 'consumes a truncated UTF-8 character at EOF instead of polling forever' do
    source, writer = IO.pipe
    keyboard = PWN::Runtime::REPL::AIConsole::Keyboard.new(source)
    writer.write("\xe7\x95".b)
    writer.close
    keys = Array.new(4) { keyboard.call }
    expect(keys).to include('�', :eof)
    expect(keyboard.call).to eq(:eof)
  ensure
    [source, writer].compact.each { |io| io.close unless io.closed? }
  end
end

describe 'frozen configuration command handoff' do
  it 'applies a model command through mission IPC with Config-style frozen outer Env' do
    Dir.mktmpdir('console-frozen-env-') do |root|
      ai = { active: :grok, providers: { grok: { model: 'before-fixture' } } }
      stub_const('PWN::Config::Env', { ai: ai, driver_opts: { pwn_env_path: File.join(root, 'absent.yaml') } }.freeze)
      allow(Dir).to receive(:home).and_return(root)
      input, sender = IO.pipe
      console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: input, curses: nil, getch: nil)
      console.start_request('/model grok after-fixture', command: true)
      expect(console.instance_variable_get(:@worker).join(10)).not_to be_nil
      expect { console.drain }.not_to raise_error
      expect(PWN::Config::Env).to be_frozen
      expect(PWN::Config::Env[:ai]).to equal(ai)
      expect(PWN::Config::Env.dig(:ai, :providers, :grok, :model)).to eq('after-fixture')
      expect(console).not_to be_busy
    ensure
      console&.stop_worker
      [input, sender, console&.instance_variable_get(:@tool_input)].compact.each { |io| io.close unless io.closed? }
    end
  end
end

describe 'mission configuration handoff' do
  include_context 'pwn tmp sandbox'

  it 'forwards the operator trace setting to console and line-mode mission loops' do
    input, sender = IO.pipe
    pry = Pry.new
    pry.config.pwn_ai_trace = true
    pry.config.pwn_ai_session_id = 'trace-handoff'
    allow(PWN::AI::Sessions).to receive(:provisional_title).and_return(nil)
    allow(PWN::AI::Sessions).to receive(:refresh_title).and_return(nil)
    allow(PWN::AI::Agent::Loop).to receive(:run) { |opts| opts[:trace] ? 'trace forwarded' : 'trace missing' }
    controller = PWN::Runtime::REPL::AIConsole::Console.new(pry: pry, input: input, curses: nil, getch: nil)
    Dir.chdir(@tmp) do
      controller.start_request('fixture')
      Timeout.timeout(10) do
        while controller.busy?
          controller.drain
          sleep 0.01
        end
      end
      expect(controller.instance_variable_get(:@timeline).map { |row| row[1] }).to include('trace forwarded')
      expect(PWN::Runtime::REPL.pwn_ai_run_steerable(request: 'fixture', pry: pry, input: input)).to eq('trace forwarded')
    end
  ensure
    controller&.stop_worker
    [input, sender].compact.each { |io| io.close unless io.closed? }
  end
end

describe 'operator workspace navigation' do
  include_context 'pwn tmp sandbox'

  before do
    allow(Dir).to receive(:home).and_return(@tmp)
    FileUtils.mkdir_p(File.join(@tmp, '.pwn'))
    stub_const('PWN::AI::Agent::SkillReview::LEDGER', File.join(@tmp, 'skill_review.jsonl'))
    stub_const('PWN::AI::Agent::OpenGoal::GOAL_FILE', File.join(@tmp, 'open_goal.json'))
    allow(Pry).to receive(:history).and_return(Pry::History.new(file_path: File.join(@tmp, 'pwn_history')))
  end

  let(:pry) { Pry.new }
  let(:console) { PWN::Runtime::REPL::AIConsole::Console.new(pry: pry, input: StringIO.new, curses: nil, getch: nil) }

  def open_view(line)
    console.submit(line)
    Timeout.timeout(5) do
      while console.instance_variable_get(:@operator_view)&.dig(:loading)
        console.instance_variable_get(:@operator_worker)&.join(0.01)
        console.send(:drain)
      end
    end
  end

  after { console.send(:stop_worker) }

  it 'lays out only visible records and scrolls upward immediately after End in a large local list' do
    screen = double('local screen').as_null_object
    allow(screen).to receive(:attron) { |*, &block| block.call }
    console.instance_variable_set(:@screen, screen)
    console.instance_variable_set(:@height, 40)
    console.instance_variable_set(:@width, 120)
    console.instance_variable_set(:@operator_view, { kind: :sessions, query: '', index: 0, offset: 0, rows: Array.new(10_000) { |i| { id: "session-#{i}", title: "Fixture #{i}" } } })
    %i[box swarm_put].each { |method| allow(console).to receive(method) }
    painted = []
    allow(console).to receive(:put) { |*args| painted << args[2] }
    expect(console).to receive(:wrap).at_most(110).times.and_call_original
    console.send(:draw_operator)
    console.handle(:end)
    console.send(:draw_operator)
    expect(painted.join).to include('session-9999')
    painted.clear
    console.handle(:page_up)
    console.send(:draw_operator)
    expect(painted.join).not_to include('session-9999')
  end

  it 'keeps input responsive while a slow local scan is blocked and ignores its stale result' do
    entered = Queue.new
    release = Queue.new
    allow(PWN::AI::Sessions).to receive(:list) do
      entered << true
      release.pop
      Array.new(10_000) { |i| { id: "session-#{i}", title: "fixture #{i}", mtime: i.to_s } }
    end
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    Timeout.timeout(1) { console.submit('/sessions') }
    expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to be < 0.2
    Timeout.timeout(2) { entered.pop }
    console.handle('x')
    expect(console.instance_variable_get(:@operator_view)[:query]).to eq('x')
    console.handle("\e")
    console.submit('/guide')
    release << true
    console.instance_variable_get(:@operator_worker).join(2)
    console.send(:drain)
    expect(console.instance_variable_get(:@operator_view)[:kind]).to eq(:guide)
    expect(console.send(:operator_content).join).not_to include('session-9999')
  ensure
    release << true
    console.instance_variable_get(:@operator_worker)&.kill
    console.instance_variable_get(:@operator_worker)&.join
  end

  it 'formats cleanup details only for the selected record rather than the entire local store' do
    rows = Array.new(10_000) { |i| { id: "session-#{i}", title: 'removable', path: "/fixture/#{i}.jsonl", files: { sha256: 'source-fingerprint' } } }
    console.instance_variable_set(:@operator_view, { kind: :cleanup, query: '', index: 0, offset: 0, rows: rows, plan: { scanned: rows.length, records: rows, candidate_ids: rows.map { |row| row[:id] } } })
    expect(PWN::Runtime::REPL).to receive(:pwn_ai_result_text).at_most(3).times.and_call_original
    expect(console.send(:operator_content).join).to include('session-9999')
    console.handle("\r")
    expect(console.send(:operator_content).join).to include('source-fingerprint', '/fixture/0.jsonl')
  end

  it 'requires the typed tested revision after inspecting the exact patch before apply' do
    root = File.join(@tmp, 'swarm')
    stub_const('PWN::AI::Agent::Swarm::SWARM_ROOT', root)
    dir = File.join(root, 'patch-mission')
    FileUtils.mkdir_p(dir)
    patch = File.join(dir, 'candidate.patch')
    File.write(patch, "diff --git a/old.rb b/old.rb\ndeleted file mode 100644\n")
    path = File.join(dir, 'solve.json')
    File.write(path, JSON.generate(status: 'accepted', revision: 'rev-one', request: 'Remove obsolete file', patch_path: patch, patch_sha256: Digest::SHA256.file(patch).hexdigest))
    open_view('/evidence')
    console.handle("\r")
    console.handle('d')
    expect(console.send(:operator_content).join).to include('deleted file mode')
    console.handle('a')
    expect(PWN::AI::Agent::Solve).to receive(:apply_patch).with(record_path: path, revision: 'rev-one', confirmation: 'APPLY rev-one').and_return(ok: false, error: 'fixture blocked apply')
    'APPLY rev-one'.chars.each { |key| console.handle(key) }
    console.handle("\r")
    expect(console.instance_variable_get(:@operator_view)[:notice]).to include('fixture blocked apply')
  end

  it 'requires typed discard for a retained cancelled checkout without inventing an apply action' do
    root = File.join(@tmp, 'swarm')
    stub_const('PWN::AI::Agent::Swarm::SWARM_ROOT', root)
    dir = File.join(root, 'cancelled-mission')
    FileUtils.mkdir_p(dir)
    path = File.join(dir, 'solve.json')
    File.write(path, JSON.generate(status: 'cancelled', request: 'Stopped candidate', worktree: { token: 'owned-token' }))
    open_view('/evidence')
    console.handle("\r")
    console.handle('x')
    expect(console.send(:operator_content).join).to include('DISCARD owned-token')
    expect(PWN::AI::Agent::Solve).to receive(:cleanup_worktree).with(record_path: path, confirmation: 'DISCARD owned-token').and_return(ok: true, status: 'removed')
    'DISCARD owned-token'.chars.each { |key| console.handle(key) }
    console.handle("\r")
    expect(console.instance_variable_get(:@operator_view)[:notice]).to include('removed')
  end

  it 'reviews learning evidence with durable rejection and blocks approval without execution proof' do
    path = File.join(@tmp, 'learning.jsonl')
    stub_const('PWN::AI::Agent::Learning::Learning::LEARNING_FILE', path)
    File.write(path, "#{JSON.generate(id: 'outcome-one', task: 'Unsupported success', status: 'conflicted', session_id: '20260101_000000_deadbeef', success: true)}\n")
    open_view('/learning inbox')
    console.handle("\r")
    expect(console.send(:operator_content).join).to include('conflicted', 'Unsupported success')
    console.handle('a')
    console.handle("\r")
    expect(console.instance_variable_get(:@operator_view)[:notice]).to include('blocked')
    console.handle('x')
    console.handle("\r")
    ledger = File.join(Dir.home, '.pwn', 'operator-learning-review.jsonl')
    expect(JSON.parse(File.readlines(ledger).last)['decision']).to eq('reject')
    expect(JSON.parse(File.read(path))['status']).to eq('conflicted')
  end

  it 'proposes, inspects, explicitly approves and rolls back an execution-backed local skill' do
    root = File.join(@tmp, '.pwn', 'skills')
    path = File.join(root, 'fixture-check', 'SKILL.md')
    FileUtils.mkdir_p(File.dirname(path))
    original = "---\nname: fixture-check\ndescription: Check fixture bytes.\n---\n\n# Fixture\n"
    File.write(path, original)
    stub_const('PWN::AI::Skills', { 'fixture-check' => { path: path, description: 'Check fixture bytes' } })
    learning = PWN::AI::Agent::Learning::Learning
    sid = PWN::AI::Sessions.create[:id]
    stdout, stderr, status = Open3.capture3('printf', 'hello')
    expect(status.exitstatus).to eq(0)
    File.open(File.join(PWN::AI::Sessions::SESSIONS_DIR, "#{sid}.jsonl"), 'a') do |file|
      file.puts(JSON.generate(role: 'tool', content: 'printf hello'))
      file.puts(JSON.generate(role: 'observation', content: { stdout: stdout, stderr: stderr, exitstatus: status.exitstatus }))
    end
    File.write(File.join(@tmp, 'observed.txt'), stdout)
    verification = PWN::AI::Agent::Verification.run(
      request: 'greeting', requirements: ['greeting'], root: @tmp,
      checks: [{ kind: 'file', requirement: 'greeting', path: 'observed.txt', expected: 'hello' }]
    )
    expect(verification[:status]).to eq(:pass)
    proof = { id: 'host-check', session_id: sid, task: 'greeting', verification: verification }
    FileUtils.mkdir_p(File.dirname(learning::LEARNING_FILE))
    File.write(learning::LEARNING_FILE, "#{JSON.generate(proof)}\n")
    expect(learning.migrate_evidence(dry_run: false)[:migrated_rows]).to eq(1)
    proof = JSON.parse(File.readlines(learning::LEARNING_FILE).first, symbolize_names: true)
    proposal = PWN::AI::Agent::SkillReview.review(
      request: 'Check fixture bytes', name: 'fixture-check', mode: 'recommend',
      procedure: { when: 'checking fixture bytes', prerequisites: 'a local fixture exists', steps: 'read the fixture content', verification: 'compare the expected bytes', failures: 'stop on differing bytes' },
      evidence: { learning_id: proof[:id], learning_sha256: Digest::SHA256.hexdigest(JSON.generate(proof)) }
    )
    open_view('/learning inbox')
    console.instance_variable_get(:@operator_view)[:index] = console.send(:operator_items).index { |row| row[:kind] == :skill }
    console.handle("\r")
    console.handle('e')
    expect(console.send(:operator_content).join).to include('printf hello')
    console.handle("\e")
    File.write(path, "#{original}external edit\n")
    console.handle('a')
    console.handle("\r")
    expect(console.instance_variable_get(:@operator_view)[:notice]).to include('source changed')
    expect(File.read(path)).to end_with("external edit\n")
    File.write(path, original)
    retained = File.binread(learning::LEARNING_FILE)
    File.write(learning::LEARNING_FILE, "#{JSON.generate(proof.merge(status: 'conflicted'))}\n")
    console.handle('a')
    console.handle("\r")
    expect(console.instance_variable_get(:@operator_view)[:notice]).to include('independent execution evidence')
    expect(File.read(path)).to eq(original)
    File.binwrite(learning::LEARNING_FILE, retained)
    console.handle('a')
    expect(console.send(:operator_content).join).to include('Append the retained procedure', path)
    expect(File.read(path)).to eq(original)
    console.handle("\r")
    expect(File.read(path)).to include('Reviewed procedure', 'compare the expected bytes')
    expect(PWN::AI::Skills['fixture-check'][:content]).to eq(File.read(path))
    digest = Digest::SHA256.hexdigest(JSON.generate(proposal))
    expect(PWN::AI::Agent::SkillReview.decide(source_sha256: digest, decision: 'reject', skills_root: root)).to include(ok: false)
    applied = File.read(path)
    File.write(path, "#{applied}later operator edit\n")
    refused = PWN::AI::Agent::SkillReview.decide(source_sha256: digest, decision: 'rollback', skills_root: root)
    expect(refused).to include(ok: false, error: include('changed after approval'))
    expect(File.read(path)).to end_with("later operator edit\n")
    File.write(path, applied)
    open_view('/learning inbox')
    console.instance_variable_get(:@operator_view)[:index] = console.send(:operator_items).index { |row| row[:kind] == :skill }
    console.handle("\r")
    console.handle('u')
    console.handle("\r")
    expect(File.read(path)).to eq(original)
    expect(PWN::AI::Skills['fixture-check'][:content]).to eq(original)
    expect(learning.evidence_transcript(row: proof)).not_to be_empty
    expect(proposal[:source_sha256]).to eq(Digest::SHA256.hexdigest(original))
  end

  it 'inserts guide examples as editable drafts and persists dismissal only on explicit action' do
    expect(PWN::AI::Agent::Loop).not_to receive(:run)
    marker = File.join(Dir.home, '.pwn', 'operator-guide-v1.dismissed')
    console.submit('/guide')
    expect(File).not_to exist(marker)
    console.handle('1')
    expect(console.instance_variable_get(:@editor).text).to include('Inspect')
    console.submit('/guide')
    console.handle('x')
    expect(File.read(marker)).to eq("dismissed\n")
  end

  it 'shows actual mission routes, local tools and actionable missing configuration without network work' do
    PWN::Config::Env[:ai] = { active: :openai, providers: { openai: { model: 'configured-model' } } }
    console.instance_variable_set(:@swarm, PWN::Runtime::REPL::AISwarm::Controller.new(session_id: 'offline'))
    allow(PWN::AI::Agent::Swarm).to receive(:personas).and_return({})
    expect(PWN::AI::Agent::Loop).not_to receive(:run)
    expect(PWN::AI::Providers::OpenAI).not_to receive(:chat)
    open_view('/readiness')
    text = console.send(:operator_content).join
    expect(text).to include('configured-model', 'openai', 'credentials', File.realpath(Dir.pwd), '60', 'protagonist')
  end

  it 'inspects persisted mission checks and candidate revision without launching work' do
    root = File.join(@tmp, 'swarm')
    stub_const('PWN::AI::Agent::Swarm::SWARM_ROOT', root)
    FileUtils.mkdir_p(File.join(root, 'mission-one'))
    File.write(File.join(root, 'mission-one', 'solve.json'), JSON.generate(request: 'Verify calculator', status: 'cancelled', revision: 'tested-revision', evidence: [{ command: 'ruby check.rb', stdout: 'observed failure', exit: 1, passed: false }], requirements: { R0: 'Verify calculator' }))
    expect(PWN::AI::Agent::Loop).not_to receive(:run)
    open_view('/evidence')
    console.handle("\r")
    text = console.send(:operator_content).join
    expect(text).to include('ruby check.rb', 'observed failure', 'tested-revision', 'cancelled')
  end
end

describe 'session maintenance command workers' do
  include_context 'pwn tmp sandbox'

  before do
    allow(Dir).to receive(:home).and_return(@tmp)
    FileUtils.mkdir_p(File.join(@tmp, '.pwn'))
    allow(Pry).to receive(:history).and_return(Pry::History.new(file_path: File.join(@tmp, 'pwn_history')))
  end

  let(:pry) { Pry.new }
  let(:console) { PWN::Runtime::REPL::AIConsole::Console.new(pry: pry, input: StringIO.new, curses: nil, getch: nil) }

  def open_view(line)
    console.submit(line)
    Timeout.timeout(5) do
      while console.instance_variable_get(:@operator_view)&.dig(:loading)
        console.instance_variable_get(:@operator_worker)&.join(0.01)
        console.send(:drain)
      end
    end
  end

  after { console.send(:stop_worker) }

  it 'routes cleanup off the input owner and hard cancels before returning ready' do
    require File.expand_path('../../../../../lib/pwn/ai/sessions/cleanup', __dir__)
    entered = PWNTestPipeQueue.new
    release = PWNTestPipeQueue.new
    owner = Process.pid
    reader, writer = IO.pipe
    console.instance_variable_set(:@input, reader)
    console.instance_variable_set(:@tool_input, writer)
    allow(PWN::AI::Sessions::Cleanup).to receive(:maintain) do |**options|
      entered << [Process.pid, options]
      release.pop
      { fixture: 'committed deletion' }
    end
    allow(PWN::AI::Sessions::Cleanup).to receive(:summary) { |result| result }
    allow(PWN::Runtime::REPL).to receive(:pwn_ai_print_result) do |value:|
      console.instance_variable_get(:@events) << [:command, value.inspect]
    end
    Timeout.timeout(2) { console.submit('/sessions cleanup') }
    pid, options = Timeout.timeout(2) { entered.pop }
    expect(pid).not_to eq(owner)
    expect(options[:dry_run]).to be(false)
    console.handle("\u0014")
    console.handle(:page_up)
    console.submit('/sessions cleanup')
    expect(entered).to be_empty
    console.handle("\u0003")
    expect(console.instance_variable_get(:@worker)).not_to be_alive
    console.send(:drain)
    expect(console.send(:busy?)).to be_falsey
    text = console.instance_variable_get(:@timeline).map { |row| row[1] }.join
    expect(text).to include('not undone')
    expect(text).not_to include('committed deletion')
    expect(text).not_to include('Request cancelled')
  ensure
    release << true if release
    console.instance_variable_get(:@worker)&.join(2)
    reader&.close
    console.instance_variable_get(:@tool_input)&.close
  end

  it 'defers a real maintenance learning lock without blocking navigation and queues errors' do
    require File.expand_path('../../../../../lib/pwn/ai/sessions/cleanup', __dir__)
    allow(PWN::AI::Sessions::Cleanup).to receive(:legacy_owners).and_return([])
    stub_const('PWN::AI::Agent::Learning::Learning::LEARNING_FILE', File.join(@tmp, '.pwn', 'learning.jsonl'))
    sid = PWN::AI::Sessions.create[:id]
    reader, writer = IO.pipe
    console.instance_variable_set(:@input, reader)
    console.instance_variable_set(:@tool_input, writer)
    lock = PWN::AI::Agent::Learning::Learning.send(:learning_lock)
    entered = PWNTestPipeQueue.new
    # Busy Learning now defers at maintenance admission, before migration.
    allow(PWN::AI::Sessions::Cleanup).to receive(:maintenance_transaction).and_wrap_original do |method, **options|
      entered << true
      method.call(**options)
    end
    Timeout.timeout(2) { console.submit('/sessions cleanup') }
    Timeout.timeout(2) { entered.pop }
    worker = console.instance_variable_get(:@worker)
    expect(worker.join(5)).to eq(worker)
    console.submit('/input fixture')
    expect(reader.read_nonblock(8)).to eq("fixture\n")
    console.handle("\u0014")
    console.handle(:page_up)
    console.handle("\u0003")
    expect(File).to exist(File.join(PWN::AI::Sessions.sessions_dir, "#{sid}.jsonl"))
    PWN::AI::Agent::Learning::Learning.send(:learning_unlock, lock: lock)
    lock = nil
    expect(worker.join(5)).to eq(worker)
    console.send(:drain)
    # A busy writer defers before deletion admission without waiting for release.
    # A fresh command must still delete, proving the stop state does not leak.
    expect(File).to exist(File.join(PWN::AI::Sessions.sessions_dir, "#{sid}.jsonl"))
    ledgers = Dir.glob(File.join(@tmp, '.pwn', 'maintenance', 'runs', '*.json')).map { |path| JSON.parse(File.read(path)) }
    expect(ledgers.last).to include('state' => 'blocked')
    expect(ledgers.last.dig('result', 'evidence_migration', 'deferred')).to eq('learning_writer_active')
    expect(console.send(:busy?)).to be_falsey
    console.submit('/sessions cleanup')
    expect(console.instance_variable_get(:@worker).join(5)).not_to be_nil
    console.send(:drain)
    expect(File).not_to exist(File.join(PWN::AI::Sessions.sessions_dir, "#{sid}.jsonl"))
    expect(console.instance_variable_get(:@timeline).select { |row| row[0] == :command }.map { |row| row[1] }.join).to include('deleted: 1')
    allow(PWN::AI::Sessions::Cleanup).to receive(:maintain).and_raise(IOError, 'fixture maintenance failed')
    console.submit('/sessions cleanup')
    expect(console.instance_variable_get(:@worker).join(2)).not_to be_nil
    console.send(:drain)
    expect(console.instance_variable_get(:@timeline).map { |row| row[1] }.join).to include('IOError: fixture maintenance failed')
    expect(console.send(:busy?)).to be_falsey
  ensure
    PWN::AI::Agent::Learning::Learning.send(:learning_unlock, lock: lock) if lock
    console.instance_variable_get(:@worker)&.join(5)
    reader&.close
    console.instance_variable_get(:@tool_input)&.close
  end

  it 'previews cleanup and applies only unchanged explicitly approved candidates' do
    require File.expand_path('../../../../../lib/pwn/ai/sessions/cleanup', __dir__)
    allow(PWN::AI::Sessions::Cleanup).to receive(:legacy_owners).and_return([])
    old = PWN::AI::Sessions.create[:id]
    open_view('/sessions cleanup --dry-run')
    expect(console.send(:operator_content).join).to include(old)
    late = PWN::AI::Sessions.create[:id]
    console.handle('a')
    expect(File).to exist(File.join(PWN::AI::Sessions.sessions_dir, "#{old}.jsonl"))
    reader, writer = IO.pipe
    console.instance_variable_set(:@input, reader)
    console.instance_variable_set(:@tool_input, writer)
    entered = PWNTestPipeQueue.new
    release = PWNTestPipeQueue.new
    # Pause inside the admitted deletion transaction, not before run checks stop.
    # Let the approved transaction complete; hard cancellation is tested above.
    allow(PWN::AI::Sessions).to receive(:delete).and_wrap_original do |method, **options|
      entered << true
      release.pop
      method.call(options)
    end
    Timeout.timeout(2) { console.handle("\r") }
    Timeout.timeout(2) { entered.pop }
    console.handle("\e")
    release << true
    expect(console.instance_variable_get(:@worker).join(5)).not_to be_nil
    console.send(:drain)
    expect(File).not_to exist(File.join(PWN::AI::Sessions.sessions_dir, "#{old}.jsonl"))
    expect(File).to exist(File.join(PWN::AI::Sessions.sessions_dir, "#{late}.jsonl"))
  ensure
    release << true if release
    console.instance_variable_get(:@worker)&.join(5)
    reader&.close
    console.instance_variable_get(:@tool_input)&.close
  end

  it 'searches sessions by stable ID and resumes the selected ID without changing a draft' do
    first = PWN::AI::Sessions.create(title: 'Duplicate title')[:id]
    second = PWN::AI::Sessions.create(title: 'Duplicate title')[:id]
    [first, second].each do |id|
      File.write(File.join(PWN::AI::Sessions.sessions_dir, "#{id}.meta.json"), JSON.generate(title: 'Duplicate title', title_source: 'summary', summary: 'Fixture summary', summary_turns: 2))
    end
    pry.config.pwn_ai_session_id = first
    editor = console.instance_variable_get(:@editor)
    editor.replace('unfinished draft')
    open_view('/sessions')
    second.chars.each { |key| console.handle(key) }
    expect(console.send(:operator_items).map { |row| row[:id] }).to eq([second])
    console.handle("\r")
    expect(console.send(:operator_content).join).to include(second, 'Duplicate title', 'RETENTION')
    console.handle('r')
    expect(pry.config.pwn_ai_session_id).to eq(second)
    expect(editor.text).to eq('unfinished draft')
  ensure
    PWN::AI::Sessions.deactivate(lease: pry.config.pwn_ai_session_lease)
  end
end

describe 'pwn-ai curses launch' do # rubocop:disable Metrics/BlockLength -- public launch, terminal lifecycle and deterministic worker integration
  include_context 'pwn tmp sandbox'

  before do
    allow(Dir).to receive(:home).and_return(@tmp)
    FileUtils.mkdir_p(File.join(@tmp, '.pwn'))
    @history_path = File.join(@tmp, 'pwn_history')
    @request_history = Pry::History.new(file_path: @history_path)
    allow(Pry).to receive(:history).and_return(@request_history)
    allow(PWN::AI::Agent::PromptBuilder).to receive(:build).and_return('offline console test')
    allow(PWN::AI::Agent::TaskSummarizer).to receive(:enabled?).and_return(false)
    allow(PWN::AI::Agent::Loop).to receive(:should_auto_introspect?).and_return(false)
    allow(PWN::AI::Agent::Loop).to receive(:may_finalize?).and_return(true)
    allow(PWN::AI::Router).to receive(:summarize).and_return('')
    @launch_pwd = Dir.pwd
    Dir.chdir(@tmp)
  end

  after { Dir.chdir(@launch_pwd) if @launch_pwd && Dir.exist?(@launch_pwd) }

  def launch(keys, startup_delay: 0, render_delay: 0, screen_rows: 30, trace: false, &tick)
    require 'pty'
    require 'timeout'
    master, input = PTY.open
    @paint = []
    owner = Thread.current
    window = double('screen')
    allow(window).to receive_messages(erase: nil, refresh: nil, setpos: nil)
    frame = []
    position = [0, 0]
    allow(window).to receive(:erase) { frame = [] }
    allow(window).to receive(:refresh) do
      sleep render_delay if render_delay.positive? && !keys.empty?
      @rendered = frame.dup
    end
    @positions = []
    allow(window).to receive(:setpos) do |*coords|
      position = coords
      @positions << coords
    end
    allow(window).to receive(:addstr) { |text|
      expect(Thread.current).to eq(owner)
      @paint << text
      frame << [*position, text]
    }
    allow(window).to receive(:attron) { |_attribute, &block| block.call }
    screen = double('curses', init_screen: window, raw: nil, noecho: nil, curs_set: nil, close_screen: nil,
                              lines: screen_rows, cols: 110, stdscr: window, has_colors?: false, resizeterm: nil)
    allow(screen).to receive(:init_screen) do
      sleep startup_delay if startup_delay.positive?
      window
    end
    @pry = Pry.new
    @pry.config.pwn_ai_session_id = PWN::AI::Sessions.create(title: 'console')[:id]
    @pry.config.pwn_ai = true
    @pry.config.pwn_ai_debug = @pry.config.pwn_ai_trace = true if trace
    @screen = screen
    output = double('terminal', tty?: true)
    previous = [$stdin, $stdout, $stderr]
    @console = nil
    allow(PWN::Runtime::REPL::AIConsole::Console).to receive(:new).and_wrap_original do |original, *args, **kwargs|
      @console = original.call(*args, **kwargs)
    end
    expired = Class.new(Exception) # rubocop:disable Lint/InheritException -- must escape Console rescue StandardError
    begin
      Timeout.timeout(60, expired) do
        reader = lambda do
          key = keys.empty? ? tick.call : keys.shift
          Thread.pass if key.nil?
          key
        end
        PWN::Runtime::REPL::AIConsole.run(pry: @pry, input: input, output: output, curses: screen, getch: reader)
      end
    rescue expired
      timeline = @console&.instance_variable_get(:@timeline).to_a.last(8).map { |type, text| [type, text.to_s[0, 400]] }
      paint = @paint.last(120).join
      raise expired, "execution expired phase=#{@launch_phase.inspect} session=#{@pry.config.pwn_ai_session_id} timeline=#{timeline.inspect} paint=#{paint[-240, 240] || paint}"
    end
    expect([$stdin, $stdout]).to eq(previous.take(2))
    expect(PWN::Log::Log.raw_stderr).to equal(previous[2])
    expect(input).to be_tty
    expect(screen).to have_received(:close_screen)
  ensure
    master&.close
    input&.close
  end

  it 'reserves one submission before spawn and acknowledges the answer only after adding it to the parent timeline' do
    @agent_cfg[:plan_first] = false
    submissions = PWN::AI::Agent::Submission
    answer = 'Fixture yellow.'
    reservations = []
    acknowledgments = []
    generation = nil
    owner = Thread.current
    allow(PWN::AI::Agent::Loop).to receive(:call_engine).and_return(role: 'assistant', content: answer, tool_calls: [])
    allow(PWN::AI::Sandbox::MissionProcess).to receive(:new).and_wrap_original do |spawn, opts|
      generation = opts.dig(:descriptor, :generation)
      reservations << [opts.dig(:descriptor, :submission_id), submissions.stats[:by_status]]
      spawn.call(opts)
    end
    allow(submissions).to receive(:delivery!).and_wrap_original do |write, **fields|
      acknowledgments << [fields, @console.instance_variable_get(:@timeline).last.take(2), Thread.current == owner]
      write.call(**fields)
    end
    late = 'Late terminal frame from a finished generation.'
    injected = false
    launch("What color is a lemon?\n".chars) do
      next if @console.busy?
      next "\u0004" if injected

      injected = true
      @console.instance_variable_get(:@events) << [:terminal_warning, late, generation]
      nil
    end
    expect(reservations).to contain_exactly([a_string_matching(/\A[0-9a-f]{32}\z/), { 'pending' => 1 }])
    expect(acknowledgments).to eq([[{ submission_id: reservations.first.first, delivery: :displayed }, [:assistant, answer], true]])
    expect(@paint).to include(a_string_including(answer))
    expect(@console.instance_variable_get(:@timeline).map { |row| row[1] }).not_to include(late)
    expect(submissions.stats).to include(total: 1, by_delivery: { 'displayed' => 1 })
    receipt = File.read(File.join(PWN::AI::Sessions.sessions_dir(read_only: true), 'support', 'submissions', reservations.first.first))
    expect(receipt).not_to include('What color is a lemon?', answer, late)
  end

  it 'records the visible admission failure when a mission cannot start' do
    allow(PWN::AI::Sandbox::MissionProcess).to receive(:new).and_raise(IOError, 'fixture worker unavailable')
    launch("What color is a lemon?\n".chars) { "\u0004" unless @console.busy? }
    expect(@console.instance_variable_get(:@timeline).map { |row| row.take(2) }).to include([:warning, 'Mission not started: fixture worker unavailable'])
    expect(PWN::AI::Agent::Submission.stats).to include(total: 1, by_status: { 'incomplete' => 1 }, by_stage: { 'admission' => 1 }, by_delivery: { 'displayed' => 1 })
  end

  it 'closes a reaped child without a terminal event as undelivered despite its visible diagnostics' do
    @agent_cfg[:plan_first] = false
    allow(PWN::AI::Agent::Loop).to receive(:run).and_wrap_original do |run, opts|
      opts.fetch(:on_notice).call('Fixture diagnostic, not a final warning.')
      run.call(opts)
    end
    allow(PWN::AI::Agent::Loop).to receive(:call_engine) { exit!(23) }
    launch("What color is a lemon?\n".chars) { "\u0004" unless @console.busy? }
    timeline = @console.instance_variable_get(:@timeline).map { |row| row.take(2) }
    expect(timeline).to include([:warning, 'Fixture diagnostic, not a final warning.'])
    expect(timeline.map(&:first)).not_to include(:assistant)
    expect(PWN::AI::Agent::Submission.stats).to include(total: 1, by_status: { 'incomplete' => 1 }, by_stage: { 'controller' => 1 }, by_delivery: { 'not_displayed' => 1 })
  end

  it 'does not count title warnings in place of a terminal reply rejected by the timeline' do
    allow(PWN::AI::Agent::Loop).to receive(:run).and_return("\e[0m")
    allow(PWN::AI::Sessions).to receive(:refresh_title) do |opts|
      opts.fetch(:on_error).call('TitleFixture')
      raise IOError, 'title fixture unavailable'
    end
    launch("What color is a lemon?\n".chars) { "\u0004" unless @console.busy? }
    timeline = @console.instance_variable_get(:@timeline).map { |row| row.take(2) }
    expect(timeline).to include([:warning, 'Session title refresh unavailable (TitleFixture); previous title retained.'], [:warning, 'IOError: title fixture unavailable'])
    expect(timeline.map(&:first)).not_to include(:assistant)
    expect(PWN::AI::Agent::Submission.stats).to include(total: 1, by_delivery: { 'not_displayed' => 1 })
  end

  it 'delivers a non-denial TurnNotice as a warning without starting a title refresh' do
    text = "The work was not verified.\n\nChat draft: fixture text."
    allow(PWN::AI::Agent::Loop).to receive(:run).and_return(PWN::AI::Agent::Loop::TurnNotice.new(text))
    title = File.join(@tmp, 'title-refresh-attempted')
    allow(PWN::AI::Sessions).to receive(:refresh_title) { File.write(title, 'called') }
    launch("Check the fixture note.\n".chars) { "\u0004" unless @console.busy? }
    terminal = @console.instance_variable_get(:@timeline).filter_map { |type, msg, *| [type, msg] if %i[assistant warning].include?(type) }
    expect(terminal).to eq([[:warning, text]])
    expect(File).not_to exist(title)
    expect(PWN::AI::Agent::Submission.stats).to include(total: 1, by_delivery: { 'displayed' => 1 })
  end

  it 'preserves an already delivered result when Ctrl+C interrupts only the title refresh' do
    @agent_cfg[:plan_first] = false
    answer = 'Fixture yellow.'
    entered = PWNTestPipeQueue.new
    allow(PWN::AI::Agent::Loop).to receive(:call_engine).and_return(role: 'assistant', content: answer, tool_calls: [])
    allow(PWN::AI::Sessions).to receive(:refresh_title) do
      entered << true
      Queue.new.pop
    end
    before_cancel = nil
    launch("What color is a lemon?\n".chars) do
      if !before_cancel && !entered.empty? && @paint.any? { |line| line.include?(answer) }
        before_cancel = PWN::AI::Agent::Submission.stats
        "\u0003"
      elsif before_cancel && !@console.busy?
        "\u0004"
      end
    end
    expect(before_cancel).to include(total: 1, by_status: { 'complete' => 1 }, by_delivery: { 'displayed' => 1 })
    expect(PWN::AI::Agent::Submission.stats).to eq(before_cancel)
  end

  it 'counts an ordinary Enter rejected while busy without counting commands or consuming the active submission' do
    @agent_cfg[:plan_first] = false
    entered = PWNTestPipeQueue.new
    allow(PWN::AI::Agent::Loop).to receive(:call_engine) do
      entered << true
      Queue.new.pop
    end
    keys = "What color is a lemon?\n".chars
    phase = :waiting
    before_cancel = nil
    launch(keys) do
      if phase == :waiting && !entered.empty?
        phase = :submitted
        keys.concat("/unused-command\nAnother ordinary request.\n".chars)
        nil
      elsif phase == :submitted
        before_cancel = PWN::AI::Agent::Submission.stats
        phase = :closing
        "\u0003"
      elsif phase == :closing && !@console.busy?
        "\u0004"
      end
    end
    expect(before_cancel).to include(total: 2, by_status: { 'pending' => 1, 'blocked' => 1 }, by_delivery: { 'unknown' => 1, 'displayed' => 1 })
    expect(PWN::AI::Agent::Submission.stats).to include(total: 2, by_stage: { 'admission' => 1, 'cancellation' => 1 }, by_delivery: { 'displayed' => 1, 'not_displayed' => 1 })
  end

  it 'rejects an ordinary request while the shared mission workspace lease is held' do
    workspace = Dir.mktmpdir('pwn-lease-')
    Dir.chdir(workspace) do
      path = File.join(Dir.tmpdir, "pwn-solve-#{Digest::SHA256.hexdigest(File.realpath(workspace))}.lock")
      expect(PWN::AI::Agent::Loop).not_to receive(:run)
      File.open(path, File::RDWR | File::CREAT, 0o600) do |lease|
        expect(lease.flock(File::LOCK_EX | File::LOCK_NB)).to be_truthy
        launch(['inspect workspace'.chars, "\r"].flatten) do
          @paint.join.include?('Workspace busy:') ? "\u0004" : nil
        end
      end
      expect(@paint.join).to include('Workspace busy:')
      expect(PWN::AI::Agent::Submission.stats).to include(total: 1, by_status: { 'blocked' => 1 }, by_stage: { 'admission' => 1 }, by_delivery: { 'displayed' => 1 })
    end
  ensure
    FileUtils.rm_rf(workspace) if workspace
  end

  it 'coalesces title jobs per session and never drops a different pending session' do
    ids = 3.times.map { PWN::AI::Sessions.create[:id] }
    ids.each_with_index { |sid, index| PWN::AI::Sessions.append(session_id: sid, role: 'user', content: "Session topic #{index}") }
    reached = Queue.new
    release = Queue.new
    calls = []
    allow(PWN::AI::Router).to receive(:summarize) do |opts|
      calls << opts[:text]
      if calls.length == 1
        reached << true
        release.pop
      end
      JSON.generate(title: "Conversation #{calls.length}", summary: opts[:text])
    end
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.send(:queue_title_update, ids[0])
    Timeout.timeout(5) { reached.pop }
    console.send(:queue_title_update, ids[1])
    console.send(:queue_title_update, ids[2])
    console.send(:queue_title_update, ids[1])
    release << true
    Timeout.timeout(5) do
      while console.instance_variable_get(:@title_worker)
        console.send(:drain)
        Thread.pass
      end
    end
    expect(calls.length).to eq(3)
    ids.each { |sid| expect(PWN::AI::Sessions.title_status(session_id: sid)[:is_summarized]).to be(true) }
  ensure
    release << true if release
    console&.instance_variable_get(:@title_worker)&.kill
  end

  it 'paints provisional and asynchronously updated summary titles in the actual SESSION pane' do
    reached = PWNTestPipeQueue.new
    release = PWNTestPipeQueue.new
    owner = Process.pid
    PWN::Config::Env[:ai] = { active: :openai, providers: { openai: { model: 'active-title-model', key: 'fixture-key' } } }
    allow(PWN::AI::Router).to receive(:summarize).and_call_original
    expect(PWN::AI::Providers::Ollama).not_to receive(:chat)
    allow(PWN::AI::Providers::OpenAI).to receive(:chat).with(hash_including(model: 'active-title-model', request: a_string_including('overall conversation', 'at most 7 words'))) do
      expect(Process.pid).not_to eq(owner)
      reached << true
      release.pop
      JSON.generate(title: 'Login and certificate repair plus automated rotation verification', summary: 'Investigated login and repaired certificates.')
    end
    allow(PWN::AI::Agent::Loop).to receive(:run) do |opts|
      expect(PWN::AI::Sessions.metadata(session_id: opts[:session_id])[:title]).to eq('Investigate login and repair all expired certificates')
      PWN::AI::Sessions.append(session_id: opts[:session_id], content: opts[:request])
      PWN::AI::Sessions.append(session_id: opts[:session_id], role: 'assistant', content: 'Certificate repaired')
      PWN::Config::Env[:ai] = { active: :ollama, providers: { ollama: { model: 'later-model', base_uri: 'http://fixture.invalid' } } }
      'Certificate repaired'
    end
    submitted = false
    unblocked = false
    listed = false
    keys = 'Investigate login and repair all expired certificates today'.chars
    launch(keys) do
      unless submitted
        submitted = true
        @pry.config.pwn_ai_session_id = PWN::AI::Sessions.create[:id]
        next "\r"
      end
      # The provider barrier can precede the IPC reader's next rendered frame.
      provisional_painted = @paint.join.include?('SESSION Investigate login and repair all expired certificates')
      if !reached.empty? && !listed && provisional_painted
        listed = true
        expect(@paint.join).to include('SESSION Investigate login and repair all expired certificates')
      end
      if listed && !unblocked
        expect(PWN::AI::Sessions.title_status(session_id: @pry.config.pwn_ai_session_id)[:is_summarized]).to be(false)
        unblocked = true
        release << true
      end
      @paint.join.include?('SESSION Login and certificate repair plus automated rotation') ? :eof : nil
    end
    expect(@paint.join).to include('SESSION Login and certificate repair plus automated rotation')
    expect(@paint.join).not_to include('SESSION Login and certificate repair plus automated rotation verification')
    title = PWN::AI::Sessions.metadata(session_id: @pry.config.pwn_ai_session_id)[:title]
    expect(PWN::AI::Sessions.resolve(identifier: title)).to eq(@pry.config.pwn_ai_session_id)
  ensure
    release << true if release
  end

  it 'resumes the displayed title after async renaming through curses with surrounding whitespace and restores history' do
    sid = PWN::AI::Sessions.create(id: '20200101_010203_abcdef12', title: 'Café  "login" repair')[:id]
    File.write(File.join(PWN::AI::Sessions.sessions_dir, "#{sid}.meta.json"), JSON.generate(title: 'Café  "login" repair', title_source: 'summary', summary: 'Fixture summary', summary_turns: 1))
    PWN::AI::Sessions.append(session_id: sid, role: 'user', content: 'Prior fixture request')
    PWN::AI::Sessions.append(session_id: sid, role: 'assistant', content: 'Prior fixture answer')
    requested = false
    selected = false
    keys = "/sessions list\n".chars
    allow(PWN::AI::Agent::Loop).to receive(:run).with(hash_including(request: 'Continue fixture', session_id: sid)) do |opts|
      expect(PWN::AI::Sessions.to_llm_messages(session_id: opts[:session_id]).map { |row| row[:content] }).to eq(['Prior fixture request', 'Prior fixture answer'])
      opts[:on_tool].call('fixture callback', {}, 'fixture result')
      'Resumed fixture complete'
    end
    launch(keys, screen_rows: 60) do
      if !selected && @paint.join.include?('title: Café  "login" repair')
        selected = true
        allow(PWN::AI::Router).to receive(:summarize).and_return(JSON.generate(title: 'Updated login repair', summary: 'Login repaired'))
        worker = Thread.new { PWN::AI::Sessions.refresh_title(session_id: sid) }
        worker.value
        keys.concat("　/sessions resume Café  \"login\" repair　\n".chars)
      elsif selected && !requested
        expect(@pry.config.pwn_ai_session_id).to eq(sid)
        requested = true
        keys.concat("Continue fixture\n".chars)
      elsif @paint.join.include?('Resumed fixture complete')
        next :eof
      end
      nil
    end
    expect(@paint.join).to include('SESSION Updated login repair', 'fixture callback')
  end

  it 'paints the same bounded legacy title that plural resume resolves' do
    sid = PWN::AI::Sessions.create(id: 'legacy_pane')[:id]
    title = 'One two three four five six seven'
    File.write(File.join(PWN::AI::Sessions.sessions_dir, "#{sid}.meta.json"), JSON.generate(title: "#{title} eight nine", title_source: 'summary'))
    launch("/sessions resume '#{title}'\n".chars) do
      @paint.join.include?("SESSION #{title} · #{sid}") ? :eof : nil
    end
    expect(@pry.config.pwn_ai_session_id).to eq(sid)
    expect(@paint.join).not_to include("SESSION #{title} eight")
  end

  ['Café  "login" repair', %q('Café  "login" repair'), 'chosen_id'].each do |identifier|
    it "switches through the editor with #{identifier.inspect} and restores persisted conversation" do
      sid = PWN::AI::Sessions.create(id: 'chosen_id', title: 'Café  "login" repair')[:id]
      PWN::AI::Sessions.create(id: 'title_looks_like_id', title: 'chosen_id')
      PWN::AI::Sessions.append(session_id: sid, role: 'user', content: 'Persisted fixture request')
      PWN::AI::Sessions.append(session_id: sid, role: 'assistant', content: 'Persisted fixture answer')
      launch("/sessions resume #{identifier}\n".chars) do
        @paint.join.include?("SESSION Café  \"login\" repair · #{sid}") ? :eof : nil
      end
      expect(@pry.config.pwn_ai_session_id).to eq(sid)
      expect(PWN::AI::Sessions.to_llm_messages(session_id: sid).map { |row| row[:content] }).to eq(['Persisted fixture request', 'Persisted fixture answer'])
    end
  end

  %i[current historical current_historical normalized].each do |variant|
    it "retains the session and NOTICE role for #{variant} duplicate titles through the editor" do
      title = variant == :normalized ? 'One two three four five six seven' : 'Repeated Café title'
      %w[variant_a variant_b].each_with_index do |id, index|
        PWN::AI::Sessions.create(id: id, title: variant == :normalized ? "#{title} #{id}" : title)
        next unless variant == :historical || (variant == :current_historical && index.zero?)

        File.write(File.join(PWN::AI::Sessions.sessions_dir, "#{id}.meta.json"), JSON.generate(title: "New title #{id}", title_aliases: [title]))
      end
      initial = nil
      keys = []
      launch(keys, screen_rows: 60) do
        unless initial
          initial = @pry.config.pwn_ai_session_id
          keys.concat("/verbose off\n/sessions resume '#{title}'\n".chars)
          next nil
        end
        :eof
      end
      expect(@pry.config.pwn_ai_session_id).to eq(initial)
      text = @rendered.map(&:last).join("\n")
      expect(text).to include('NOTICE', 'session unchanged', 'id: variant_a', 'id: variant_b', '/sessions resume <ID>')
      expect(text).to include('title: New title variant_a') if %i[historical current_historical].include?(variant)
    end
  end

  it 'keeps the current session for an unknown title submitted through the editor' do
    initial = nil
    keys = []
    launch(keys) do
      unless initial
        initial = @pry.config.pwn_ai_session_id
        keys.concat("/sessions resume nonexistent title\n".chars)
        next nil
      end
      :eof
    end
    expect(@pry.config.pwn_ai_session_id).to eq(initial)
    expect(@paint.join).to include('not found')
  end

  it 'shows complete duplicate candidates as a NOTICE even in compact view without switching' do
    %w[older_candidate newer_candidate].each_with_index do |id, index|
      session = PWN::AI::Sessions.create(id: id, title: 'Repeated Café title')
      time = Time.iso8601(index.zero? ? '2026-01-02T03:04:05Z' : '2026-07-02T03:04:05Z')
      File.utime(time, time, session[:path])
    end
    expect(PWN::AI::Agent::Loop).not_to receive(:run)
    initial = nil
    keys = []
    launch(keys, screen_rows: 60) do
      unless initial
        initial = @pry.config.pwn_ai_session_id
        keys.concat("/verbose off\n/sessions resume Repeated Café title\n".chars)
        next nil
      end
      :eof
    end
    expect(@pry.config.pwn_ai_session_id).to eq(initial)
    text = @rendered.map(&:last).join("\n")
    expect(text).to include('NOTICE', 'Ambiguous session title', 'id: older_candidate', 'id: newer_candidate', 'title: Repeated Café title', '/sessions resume older_candidate')
    expect(text.index('id: older_candidate')).to be < text.index('id: newer_candidate')
    %w[2026-01-02T03:04:05Z 2026-07-02T03:04:05Z].each do |time|
      expect(text).to include(Time.iso8601(time).getlocal.strftime('%Y-%m-%d %H:%M:%S%z'))
    end
  end

  it 'keeps the active session on ambiguous titles and rejects removed or prefix commands through curses' do
    %w[duplicate_one duplicate_two].each { |id| PWN::AI::Sessions.create(id: id, title: 'Repeated title') }
    expect(PWN::AI::Agent::Loop).not_to receive(:run)
    initial = nil
    keys = []
    launch(keys, screen_rows: 60) do
      unless initial
        initial = @pry.config.pwn_ai_session_id
        keys.concat("/sessions resume Repeated title\n/session resume duplicate_one\n/sessions-extra resume duplicate_one\n".chars)
        next nil
      end
      :eof
    end
    expect(@pry.config.pwn_ai_session_id).to eq(initial)
    expect(@paint.join).to include('Ambiguous session title', 'duplicate_one', 'duplicate_two', 'Unknown command.')
  end

  it 'does not repaint a resumed session with an old summary worker result' do
    pry = Pry.new
    old = PWN::AI::Sessions.create(title: 'Old conversation')
    current = PWN::AI::Sessions.create(title: 'New conversation')
    pry.config.pwn_ai_session_id = current[:id]
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: pry, input: StringIO.new, curses: nil, getch: nil)
    events = console.instance_variable_get(:@events)
    events << [:session_title, current[:meta]]
    events << [:session_title, old[:meta].merge(title: 'Old worker finished late')]
    console.drain
    expect(console.instance_variable_get(:@session_metadata)).to eq(current[:meta])
    expect(pry.config.pwn_ai_session_id).to eq(current[:id])
  end

  it 'keeps complete command results visible in compact mode and wraps within the pane padding' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: Curses, getch: nil)
    text = "records:\n  1. #{'value ' * 4000}END"
    console.add(:command, text)
    console.instance_variable_set(:@verbose, false)
    expect(console.instance_variable_get(:@timeline).last[1]).to eq(text)
    [12, 40, 80].each do |limit|
      rows = console.timeline_rows(limit).drop(1).map(&:last)
      expect(rows.join).to include('END')
      expect(rows.map { |row| Unicode::DisplayWidth.of(row) }.max).to be <= limit
    end
  end

  it 'preserves actionable command notices in one complete NOTICE-role event' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    queue = Queue.new
    output = PWN::Runtime::REPL::AIConsole::EventIO.new(queue)
    text = "Candidates:\n#{"id: fixture\n" * 3000}\nFINAL CANDIDATE"
    output.command_notice(text)
    console.add(*queue.pop)
    expect(queue).to be_empty
    expect(console.instance_variable_get(:@timeline).last.take(2)).to eq([:notice, text])
    console.instance_variable_set(:@verbose, false)
    allow(console).to receive(:tone) { |role| role }
    rows = console.timeline_rows(80)
    expect(rows.first).to match([:notice, a_string_starting_with('NOTICE')])
    expect(rows.last).to eq([:notice, '  FINAL CANDIDATE'])
  end

  it 'keeps nested command continuation rows indented without parsing user or tool JSON' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: Curses, getch: nil)
    console.add(:command, "tools:\n  1.\n    description: a nested value that wraps across several rows")
    body = console.timeline_rows(24).drop(1).map(&:last)
    expect(body.drop(2)).to all(start_with('      '))
    expect(body.map { |line| Unicode::DisplayWidth.of(line) }.max).to be <= 24
    deep = console.wrap_command("#{' ' * 21}界", 22)
    expect(deep.map { |line| Unicode::DisplayWidth.of(line) }.max).to be <= 22
    expect(deep.join).to eq("#{' ' * 21}界")
    raw = '{"code":[false,null]}'
    %i[operator tool result assistant].each do |type|
      console.add(type, raw)
      expect(console.instance_variable_get(:@timeline).last[1]).to eq(raw)
    end
  end

  it 'edits system role in an isolated multiline modal and preserves mission cursor on save and cancel' do
    PWN::Config::Env[:ai] = { active: 'openai', providers: { openai: { system_role_content: "first\nsecond" } } }
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: Curses, getch: nil)
    editor = console.instance_variable_get(:@editor)
    editor.place('mission draft', 4)
    console.submit('/system-role')
    expect(console.instance_variable_get(:@role_editor).text).to eq("first\nsecond")
    console.handle("\u0015")
    "new\nrole".chars.each { |key| console.handle(key) }
    ["\u0012", "\u0007", "\u000f", "\u000c"].each { |key| console.handle(key) }
    expect(editor.text).to eq('mission draft')
    expect(editor.cursor).to eq(4)
    expect(PWN::Runtime::REPL).to receive(:pwn_ai_apply_system_role).with(engine: 'openai', content: "new\nrole").and_return(:saved)
    console.handle("\u0013")
    expect(console.instance_variable_get(:@role_editor)).to be_nil
    console.submit('/system-role')
    console.handle('x')
    console.handle("\e")
    expect(editor.text).to eq('mission draft')
    expect(editor.cursor).to eq(4)
    expect(PWN::Config::Env.dig(:ai, :providers, :openai, :system_role_content)).to eq("first\nsecond")
  end

  it 'saves system role from curses to an encrypted vault and the next provider payload' do
    previous_driver_opts = PWN::Config::Env[:driver_opts]
    path = File.join(@tmp, 'role.yaml')
    key = Base64.strict_encode64('k' * 32)
    iv = Base64.strict_encode64('i' * 16)
    PWN::Config::Env[:ai] = { active: 'openai', providers: { openai: { model: 'gpt-4o', system_role_content: 'original role' } } }
    File.write(path, YAML.dump(ai: PWN::Config::Env[:ai]))
    File.write("#{path}.decryptor", YAML.dump(key: key, iv: iv))
    PWN::Vault.encrypt(file: path, key: key, iv: iv)
    ciphertext = File.binread(path)
    PWN::Config::Env[:driver_opts] = { pwn_env_path: path, pwn_dec_path: "#{path}.decryptor" }
    allow(PWN::AI::Agent::PromptBuilder).to receive(:build).and_wrap_original do |method, opts|
      method.call(opts.merge(thin: true))
    end
    allow(PWN::AI::Providers::OpenAI).to receive(:open_ai_rest_call) do |opts|
      expect(opts[:http_body][:messages].find { |message| message[:role] == 'system' }[:content]).to start_with("Saved role\nsecond line")
      { choices: [{ message: { role: 'assistant', content: 'Role forwarded.', tool_calls: [] } }] }.to_json
    end
    keys = "/system-role\n".chars
    phase = :cancel
    launch(keys) do
      case phase
      when :cancel
        expect(@paint.join).to include('SYSTEM ROLE CONTENT', 'original role', 'Ctrl+S Save', 'Esc Cancel')
        keys.concat("\u0015discarded\e".chars)
        phase = :reopen
        nil
      when :reopen
        expect(File.binread(path)).to eq(ciphertext)
        expect(PWN::Config::Env.dig(:ai, :providers, :openai, :system_role_content)).to eq('original role')
        keys.concat("\n\u0015Saved role\nsecond line\u0013".chars)
        phase = :request
        nil
      when :request
        expect(rendered_header).to include('Saved role second line')
        keys.concat("\u0015what color is a lemon?\n".chars)
        phase = :done
        nil
      else
        @paint.any? { |row| row.include?('Role forwarded.') } ? "\u0004" : Thread.pass && nil
      end
    end
    expect(File.binread(path)).not_to include('Saved role')
    PWN::Vault.decrypt(file: path, key: key, iv: iv)
    expect(YAML.load_file(path, symbolize_names: true).dig(:ai, :providers, :openai, :system_role_content)).to eq("Saved role\nsecond line")
  ensure
    PWN::Config::Env[:driver_opts] = previous_driver_opts
  end

  it 'keeps failed system role edits open and blocks request and swarm context mutation' do
    PWN::Config::Env[:ai] = { active: 'openai', providers: { openai: { system_role_content: 'original' } } }
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: Curses, getch: nil)
    console.instance_variable_set(:@worker, double(alive?: true))
    console.submit('/system-role')
    expect(console.instance_variable_get(:@role_editor)).to be_nil
    console.instance_variable_set(:@worker, nil)
    console.instance_variable_set(:@swarm, double(busy?: true))
    console.submit('/system-role')
    expect(console.instance_variable_get(:@role_editor)).to be_nil
    console.instance_variable_set(:@swarm, nil)
    console.submit('/system-role')
    allow(PWN::Runtime::REPL).to receive(:persist_ai_selection).and_return(false)
    console.handle('x')
    console.handle("\u0013")
    expect(console.instance_variable_get(:@role_editor).text).to eq('originalx')
    expect(console.instance_variable_get(:@role_error)).to include('Not saved')
    expect(PWN::Config::Env.dig(:ai, :providers, :openai, :system_role_content)).to eq('original')
  end

  it 'moves the role cursor between multiline grapheme columns without history recall' do
    PWN::Config::Env[:ai] = { active: 'openai', providers: { openai: { system_role_content: "αβ\nx\nlast" } } }
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: Curses, getch: nil)
    console.submit('/system-role')
    role = console.instance_variable_get(:@role_editor)
    console.handle(:up)
    expect(role.cursor).to eq(4)
    console.handle(:up)
    expect(role.cursor).to eq(1)
    console.handle(:down)
    expect(role.cursor).to eq(4)
    console.handle(:left)
    console.handle(:delete)
    console.handle('新')
    expect(role.text).to eq("αβ\n新\nlast")
  end

  it 'approves the exact proposed memory_remember fields through the public curses launch' do
    @agent_cfg[:plan_first] = false
    allow(PWN::AI::Sessions).to receive(:refresh_title).and_return(nil)
    fields = { key: ' Display.units ', value: "  °C\t\"literal\\n\"\n#{'界' * 600}\u007f END  ", category: 'preference' }
    call = { id: 'fixture-save', type: 'function', function: { name: 'memory_remember', arguments: JSON.generate(fields) } }
    allow(PWN::AI::Agent::Loop).to receive(:call_engine).and_return(
      { role: 'assistant', tool_calls: [call] }, { role: 'assistant', content: 'Review finished.', tool_calls: [] }
    )
    keys = "Remember my display units.\n".chars
    approved = false
    launch(keys) do
      ticket = @rendered.filter_map { |_y, _x, text| text[%r{/memory approve ([0-9a-f]{16})}, 1] }.first
      if !approved && ticket
        expect(File).not_to exist(PWN::AI::Memory::MEMORY_FILE)
        rows = @console.timeline_rows(50).map { |row| row.last.delete_prefix('  ') }.join
        escaped = JSON.generate(fields[:value], ascii_only: true).gsub("\x7f", '\\u007f')
        expect(rows).to include('"key": " Display.units "', '"category": "preference"', "\"value\": #{escaped}")
        approved = true
        keys.concat("/memory approve #{ticket}\n".chars)
        nil
      elsif !@console.busy?
        "\u0004"
      end
    end
    expect(approved).to be(true), "no review prompt: #{@console.instance_variable_get(:@timeline).map { |type, text| [type, text[0, 240]] }.inspect}"
    stored = JSON.parse(File.read(PWN::AI::Memory::MEMORY_FILE))
    expect(stored.keys).to eq([fields[:key]])
    expect(stored.fetch(fields[:key]).values_at('value', 'category')).to eq(fields.values_at(:value, :category))
  end

  it 'runs the real Loop from the public launch, steering a blocked model without a second input reader' do
    loop_module = PWN::AI::Agent::Loop
    entered = PWNTestPipeQueue.new
    recorded = PWNTestPipeQueue.new
    calls = []
    Thread.current[:pwn_console_probe] = :copied
    allow(loop_module).to receive(:call_engine) do |opts|
      expect(Thread.current[:pwn_console_probe]).to eq(:copied)
      expect(Thread.current[:pwn_steering_input].reader).to be_nil
      calls << opts[:messages].map(&:dup)
      recorded << calls.last
      if calls.length == 1
        entered << true
        Queue.new.pop
      end
      { role: 'assistant', content: 'Yellow.', tool_calls: [] }
    end
    keys = "what color is a passion fruit?\n".chars
    steered = false
    launch(keys) do
      if !steered && !entered.empty?
        entered.pop
        steered = true
        keys.concat("/steer what color is a lemon?\n".chars)
      elsif @paint.any? { |row| row.include?('Yellow.') }
        "\u0004"
      else
        Thread.pass
        nil
      end
    end
    calls << recorded.pop until recorded.empty?
    expect(calls.length).to eq(2)
    expect(calls.last.select { |row| row[:role].to_s == 'user' }.map { |row| row[:content] }).to include('what color is a lemon?')
    expect(@paint.join).to include('pwn-ai', 'ASSISTANT', 'MISSION', 'steering')
  ensure
    Thread.current[:pwn_console_probe] = nil
  end

  it 'opens a draft-preserving swarm workspace and sends only after explicit confirmation' do
    allow(PWN::AI::Agent::Swarm).to receive(:personas).and_return(scout: { role: 'Inspect evidence', engine: 'ollama', model: 'fixture' })
    allow(PWN::AI::Agent::Swarm).to receive(:create).and_return(swarm_id: 'fixture')
    allow(PWN::AI::Agent::Swarm).to receive(:ask).with(include(name: 'scout', request: 'mission draft')).and_return(reply: 'Workspace result')
    keys = "mission draft\u0007a".chars
    stage = 0
    launch(keys) do
      case stage
      when 0
        expect(PWN::AI::Agent::Swarm).not_to have_received(:ask)
        expect(@paint.join).to include('SWARM WORKSPACE', 'Inspect evidence', 'fixture', 'Confirm')
        stage = 1
        "\r"
      when 1
        if @paint.join.include?('Workspace result')
          stage = 2
          "\e"
        end
      when 2
        expect(@paint.last(100).join).to include('mission draft')
        "\u0004"
      end
    end
    expect(@paint.join).to include('Workspace result')
  end

  it 'cancels a blocked model on Ctrl+C, returns idle, and does not kill another worker' do
    entered = PWNTestPipeQueue.new
    foreign = Thread.new { sleep }
    allow(PWN::AI::Agent::Loop).to receive(:call_engine) {
      entered << true
      Queue.new.pop
    }
    keys = "what color is a lemon?\n".chars
    cancelled = false
    launch(keys) do
      if !cancelled && !entered.empty?
        cancelled = true
        "\u0003"
      elsif @paint.any? { |row| row.include?('Mission cancelled; all owned processes reaped') }
        "\u0004"
      else
        Thread.pass
        nil
      end
    end
    expect(foreign).to be_alive
    expect(PWN::AI::Agent::Submission.stats).to include(total: 1, by_status: { 'cancelled' => 1 }, by_stage: { 'cancellation' => 1 }, by_delivery: { 'not_displayed' => 1 })
  ensure
    foreign&.kill
    foreign&.join
  end

  [0, 3.1].each do |startup_delay|
    it "leaves a provider blocked in native IO without waiting for that read to return (startup #{startup_delay}s)" do
      entered = PWNTestPipeQueue.new
      returned = PWNTestPipeQueue.new
      provider = nil
      started = nil
      allow(PWN::AI::Agent::Loop).to receive(:call_engine) do
        Thread.handle_interrupt(Exception => :never) do
          entered << File.read('/proc/thread-self/stat').split.first
          sleep 8
          returned << true
        end
      end
      keys = "what color is a lemon?\n".chars
      launched = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      launch(keys, startup_delay: startup_delay, render_delay: startup_delay.positive? ? 0.02 : 0) do
        provider ||= entered.pop unless entered.empty?
        if !started && provider && File.read("/proc/#{provider}/status").match?(/^State:\s+S/)
          # Elapsed is painted before call_engine: it is not a provider barrier.
          # Time from delivered Ctrl+C, excluding startup and per-key rendering.
          started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          "\u0003"
        elsif @paint.any? { |row| row.include?('Mission cancelled; all owned processes reaped') }
          "\u0004"
        else
          Thread.pass
          nil
        end
      end
      expect(started).not_to be_nil
      expect(started - launched).to be >= startup_delay
      expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to be < 3
      expect(returned).to be_empty
      expect(File.exist?("/proc/#{provider}")).to be(false)
    ensure
      entered&.close
      returned&.close
    end
  end

  it 'forwards tool input, preserves completed evidence before steering, and locks settings while running' do
    @agent_cfg[:plan_first] = false # The fixture supplies the model's interactive tool request.
    entered = PWNTestPipeQueue.new
    calls = 0
    observed = PWNTestPipeQueue.new
    allow(PWN::AI::Agent::Loop).to receive(:call_engine) do
      calls += 1
      if calls == 1
        { role: 'assistant', tool_calls: %w[first stale].map { |id| { id: id, type: 'function', function: { name: 'shell', arguments: '{}' } } } }
      else
        { role: 'assistant', content: 'Yellow.', tool_calls: [] }
      end
    end
    allow(PWN::AI::Agent::Dispatch).to receive(:call) do
      entered << true
      answer = $stdin.gets
      observed << answer
      JSON.generate(success: true, result: { stdout: answer, exitstatus: 0 })
    end
    expect(PWN::Runtime::REPL).not_to receive(:pwn_ai_run_model)
    keys = "What color is noted in the fixture file?\n".chars
    sent = false
    launch(keys) do
      if !sent && !entered.empty?
        sent = true
        keys.concat("/model openai wrong\n/steer what color is a lemon?\n/input tool answer\n".chars)
        nil
      elsif @paint.any? { |row| row.include?('Yellow.') }
        "\u0004"
      else
        Thread.pass
        nil
      end
    end
    expect(observed.pop).to eq("tool answer\n")
    expect(observed).to be_empty
    expect(@paint.join).to include('TOOL', 'RESULT', 'tool answer', 'Settings and new requests wait')
    expect(@paint.join).to include('tools 1')
  end

  it 'closes the tool prompt pipe on busy exit and joins rather than orphaning the active request' do
    @agent_cfg[:plan_first] = false
    entered = PWNTestPipeQueue.new
    finished = PWNTestPipeQueue.new
    allow(PWN::AI::Agent::Loop).to receive(:call_engine).and_return(
      { role: 'assistant', tool_calls: [{ id: 'prompt', type: 'function', function: { name: 'shell', arguments: '{}' } }] }
    )
    allow(PWN::AI::Agent::Dispatch).to receive(:call) do
      entered << true
      answer = $stdin.gets
      finished << answer
      JSON.generate(success: true, result: { stdout: 'prompt completed', exitstatus: 0 })
    end
    keys = "What color is noted in the fixture file?\n".chars
    launch(keys) { entered.empty? ? nil : "\u0004" }
    expect(finished).to be_empty # Hard cancellation does not resume the tool to finish its writes.
  end

  it 'wraps menu selection without changing the draft or persistent history, then recalls after Escape' do
    stored = "first request\nsecond request\n"
    File.write(@history_path, stored)
    @request_history.load
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    editor = console.instance_variable_get(:@editor)
    console.seed_request_history
    '/verbose '.each_char { |key| console.handle(key) }
    menu = console.instance_variable_get(:@menu)
    expect(menu.map { |item| item[:label] }).to eq(%w[off on])
    draft = [editor.text.dup, editor.cursor]
    console.handle(:up)
    expect(console.instance_variable_get(:@menu_index)).to eq(1)
    console.handle(:down)
    expect(console.instance_variable_get(:@menu_index)).to eq(0)
    console.handle("\u0010")
    expect(console.instance_variable_get(:@menu_index)).to eq(1)
    console.handle("\u000e")
    expect(console.instance_variable_get(:@menu_index)).to eq(0)
    expect(console.instance_variable_get(:@menu)).to eq(menu)
    expect([editor.text, editor.cursor]).to eq(draft)
    expect(File.read(@history_path)).to eq(stored)
    console.handle("\e")
    expect(console.instance_variable_get(:@menu)).to be_nil
    console.handle(:up)
    expect(editor.text).to eq('second request')
    console.handle(:up)
    expect(editor.text).to eq('first request')
    console.handle(:down)
    expect(editor.text).to eq('second request')
    console.handle(:down)
    expect([editor.text, editor.cursor]).to eq(draft)
    expect(File.read(@history_path)).to eq(stored)
  end

  it 'keeps typing filters live after arrow selection and accepts the selected completion with Tab' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    editor = console.instance_variable_get(:@editor)
    '/verbose '.each_char { |key| console.handle(key) }
    console.handle(:down)
    console.handle("\t")
    expect(editor.text.strip).to eq('/verbose on')
    console.handle("\u0015")
    '/verbose '.each_char { |key| console.handle(key) }
    console.handle(:up)
    'on'.each_char { |key| console.handle(key) }
    expect(console.instance_variable_get(:@menu).map { |item| item[:label] }).to eq(['on'])
    expect(console.instance_variable_get(:@menu_index)).to eq(0)
    console.handle("\t")
    expect(editor.text.strip).to eq('/verbose on')
  end

  it 'loads prior operator requests and keeps session event colors distinct' do
    pry = Pry.new
    pry.config.pwn_ai_session_id = 'color-history'
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: pry, input: StringIO.new, curses: nil, getch: nil)
    @request_history << 'prior mission'
    expect(PWN::AI::Sessions).not_to receive(:load)
    console.send(:seed_request_history)
    console.handle(:up)
    expect(console.instance_variable_get(:@editor).text).to eq('prior mission')
    console.add(:operator, 'look here')
    console.add(:assistant, 'answer')
    console.add(:task, 'plan')
    console.add(:tool, 'shell')
    console.add(:result, 'evidence')
    colors = console.timeline_rows(40).each_with_object({}) do |(color, text), found|
      found[:operator_label] = color if text.start_with?('OPERATOR')
      found[:operator_body] = color if text.include?('look here')
      found[:assistant] = color if text.include?('answer')
      found[:task] = color if text.include?('plan')
      found[:tool] = color if text.include?('shell')
      found[:result] = color if text.include?('evidence')
    end
    expect(colors).to eq(operator_label: 4, operator_body: 5, assistant: 5, task: 2, tool: 1, result: 3)
  end

  it 'shows model thinking in the session pane even when compact' do
    pry = Pry.new
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: pry, input: StringIO.new, curses: nil, getch: nil)
    console.instance_variable_set(:@verbose, false)
    console.add(:thinking, 'The lemon is yellow because of carotenoids.')
    console.add(:assistant, 'Yellow.')
    text = console.timeline_rows(60).map { |_color, row| row }.join("\n")
    expect(text).to include('THINKING')
    expect(text).to include('The lemon is yellow because of carotenoids.')
    expect(text).to include('ASSISTANT')
    expect(text).to include('Yellow.')
  end

  it 'uses template colors for every unconfigured role without mutating defaults or overrides' do
    defaults = PWN::Config::Mgmt.env_template.dig(:runtime, :repl, :aiconsole, :theme)
    [nil, {}, 'invalid'].each do |configured|
      expect(PWN::Runtime::REPL::AIConsole.theme(theme: configured)).to eq(defaults)
    end
    overrides = defaults.transform_values { 'blue' }.freeze
    expect(PWN::Runtime::REPL::AIConsole.theme(theme: overrides)).to eq(overrides)
    expect(overrides.values.uniq).to eq(['blue'])
    PWN::Config::Env[:ai] = {}
    expect(PWN::Runtime::REPL::AIConsole.theme).to eq(defaults)
    expect(PWN::Config::Mgmt.env_template.dig(:runtime, :repl, :aiconsole, :theme)).to eq(defaults)
  end

  it 'applies ai.tui.theme and ignores unknown color names' do
    previous = PWN::Config::Env[:ai]
    previous_runtime = PWN::Config::Env[:runtime]
    PWN::Config::Env[:runtime] = { repl: { aiconsole: { theme: { assistant: 'blue', border: 'nope' } } } }
    theme = PWN::Runtime::REPL::AIConsole.theme
    expect(theme[:assistant]).to eq('blue')
    expect(theme[:border]).to eq('black')
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.add(:assistant, 'themed answer')
    color = console.timeline_rows(40).find { |_pair, text| text.include?('themed answer') }&.first
    expect(color).to eq(6)
    console.instance_variable_set(:@height, 20)
    console.instance_variable_set(:@width, 80)
    painted = []
    allow(console).to receive(:put) { |row, column, text, pair| painted << [row, column, text, pair] }
    console.box(0, 0, 4, 24, 'MISSION')
    expect(painted.first[3]).to eq(console.tone(:border))
    title = painted.find { |row, _column, text, _pair| row.zero? && text.include?('MISSION') }
    expect(title[3]).to eq(console.tone(:title))
    expect(title[3]).not_to eq(painted.first[3])
  ensure
    PWN::Config::Env[:ai] = previous
    PWN::Config::Env[:runtime] = previous_runtime
  end

  it 'draws every game without wordmark glyphs in color, monochrome and tiny panes' do
    PWN::Banner.mini_names.product([1, 3, 5, 8, 16, 20], [true, false]).each do |name, size, colors|
      console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
      allow(PWN::Banner).to receive(:mini_names).and_return([name])
      now = 100.0
      allow(Process).to receive(:clock_gettime).with(Process::CLOCK_MONOTONIC) { now }
      console.instance_variable_set(:@banner_colors, colors)
      console.instance_variable_set(:@banner_two_colors, colors)
      calls = []
      allow(console).to receive(:put) { |*args| calls << args }
      console.draw_banner(size)
      now += 10.0
      console.draw_banner(size)
      expect(calls.map { |_, _, text| text }.join).not_to match(/[PWN]/)
      expect(calls).to all(satisfy { |y, x, text| y.between?(1, size) && x >= 1 && x + text.length <= size + 1 })
      expect(console.banner_frame(size).join).not_to match(/[PWN]/)
    end
  end

  it 'selects one mini-banner per session and advances only from monotonic elapsed time' do
    pry = Pry.new
    pry.config.pwn_ai_session_id = 'banner-one'
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: pry, input: StringIO.new, curses: nil, getch: nil)
    console.instance_variable_set(:@banner_activated, true)
    choices = PWN::Banner.mini_names.first(2)
    allow(PWN::Banner).to receive(:mini_names).and_return(choices)
    allow(choices).to receive(:sample).and_return(*choices)
    now = 100.0
    allow(Process).to receive(:clock_gettime).with(Process::CLOCK_MONOTONIC) { now }
    first = console.banner_frame(8)
    expect(first).to eq(PWN::Banner.mini_frame(name: choices.first, frame: 0, width: 8, height: 8, branding: false))
    now += PWN::Banner::MINI_FRAME_SECONDS / 2
    expect(console.banner_frame(8)).to eq(first)
    now += PWN::Banner::MINI_FRAME_SECONDS * 0.75
    expect(console.banner_frame(8)).to eq(PWN::Banner.mini_frame(name: choices.first, frame: 1, width: 8, height: 8, branding: false))
    now += PWN::Banner::MINI_FRAME_SECONDS * PWN::Banner::MINI_FRAME_COUNT
    expect(console.banner_frame(12)).to eq(PWN::Banner.mini_frame(name: choices.first, frame: 1, width: 12, height: 12, branding: false))
    expect(choices).to have_received(:sample).once
    pry.config.pwn_ai_session_id = 'banner-two'
    expect(console.banner_frame(8)).to eq(PWN::Banner.mini_frame(name: choices.last, frame: 0, width: 8, height: 8, branding: false))
    expect(choices).to have_received(:sample).twice
  end

  it 'centers capped retro artwork inside a larger cell-square canvas' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.instance_variable_set(:@banner_activated, true)
    allow(PWN::Banner).to receive(:mini_names).and_return([:pacman])
    allow(Process).to receive(:clock_gettime).with(Process::CLOCK_MONOTONIC).and_return(100.0)
    size = 24
    canvas = console.banner_frame(size)
    art = PWN::Banner.mini_frame(name: :pacman, frame: 0, width: size, height: size, branding: false)
    expect(canvas.length).to eq(size)
    expect(canvas.map(&:length)).to all(eq(size))
    top = (size - art.length) / 2
    left = (size - art.first.length) / 2
    expect(canvas.slice(top, art.length).map { |row| row[left, art.first.length] }).to eq(art)
    expect(canvas.first(top)).to all(eq(' ' * size))
  end

  it 'paints falling blocks against the actual pane floor even beyond sixteen cells' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.instance_variable_set(:@banner_activated, true)
    allow(PWN::Banner).to receive(:mini_names).and_return([:falling_blocks])
    now = 100.0
    allow(Process).to receive(:clock_gettime).with(Process::CLOCK_MONOTONIC) { now }
    console.banner_frame(20, cells: true)
    seed = console.instance_variable_get(:@banner_seed)
    frames = PWN::Banner.send(:mini_replay, name: :falling_blocks, width: 20, height: 21, seed: seed)
    tick = frames.index { |frame| frame[:event] == :lock }
    now += (tick + 0.1) * PWN::Banner::MINI_FRAME_SECONDS
    calls = []
    allow(console).to receive(:put) { |*args| calls << args }
    console.draw_banner(20)
    expect(calls.select { |y, _x, text| y == 20 && text.strip != '' }).not_to be_empty
    expect(calls.map { |_, _, text| text }.join).not_to match(/[PWN]/)
    expect(calls).to all(satisfy { |y, x, text| y.between?(1, 20) && x >= 1 && x + text.length <= 21 })
  end

  it 'carves a themed cell-square banner pane only when all settings still fit, keeping bounds and draft' do
    allow(PWN::Banner).to receive(:mini_names).and_return([:falling_blocks])
    PWN::Config::Env[:runtime] = { repl: { aiconsole: { theme: { category: 'magenta', header: 'white', border: 'blue', title: 'red' } } } }
    PWN::Config::Env[:ai] = { active: :ollama,
                              providers: { ollama: { model: 'fixture', system_role_content: 'Complete functional settings.', reasoning_effort: 'high' } } }
    screen = double(erase: nil, refresh: nil, setpos: nil, addstr: nil)
    curses = double(lines: 36, cols: 120)
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: curses, getch: nil)
    console.instance_variable_set(:@screen, screen)
    console.instance_variable_get(:@editor).place('retained draft', 4)
    painted = []
    rectangles = []
    allow(console).to receive(:put) { |*args| painted << args }
    allow(console).to receive(:box).and_wrap_original do |method, *args|
      rectangles << args
      method.call(*args)
    end
    allow(PWN::Banner).to receive(:mini_cells).and_call_original
    console.draw
    expect(rectangles).to include([0, 0, 10, 10, ''])
    expect(rectangles).to include([0, 10, 10, 109, "pwn-ai v#{PWN::VERSION}"])
    expect(console.instance_variable_get(:@header_text_column)).to eq(12)
    expect(painted).to include([2, 12, 'PROVIDER (ENGINE):', console.tone(:category)])
    expect(painted.any? { |y, x, text, color| y == 0 && x == 0 && text.include?('╭') && color == console.tone(:border) }).to be(true)
    expect(painted.any? { |y, x, _text, _color| y == 0 && x == 2 }).to be(false)
    expect(painted.select { |y, x, _text, _color| y < 10 && x < 10 }.map { |_, _, text| text }.join).not_to match(/[PWN]/)
    expect(painted.select { |y, x, text, _color| y.between?(1, 8) && x == 1 && text == ' ' * 8 }.length).to eq(8)
    expect(painted.select { |y, _x, _text, _color| y < 10 }).to all(satisfy { |y, x, text, _color| y >= 0 && x >= 0 && x + console.width(text) <= 120 })
    expect(PWN::Banner).not_to have_received(:mini_cells)
    expect(console.banner_frame(8, cells: true).flatten.map { |cell| cell[:foreground] }.uniq).to eq([:white])
    [[80, 36], [120, 24]].each do |columns, rows|
      allow(curses).to receive_messages(cols: columns, lines: rows)
      rectangles.clear
      console.draw
      expect(rectangles.map(&:last)).not_to include('')
      expect(console.instance_variable_get(:@header_text_column)).to eq(2)
    end
    allow(curses).to receive_messages(cols: 120, lines: 26)
    PWN::Config::Env[:ai][:providers][:ollama][:system_role_content] = 'operator ' * 200
    console.draw
    expect(console.instance_variable_get(:@header_text_column)).to eq(2)
    expect(console.header_lines('ollama', 'fixture', 115).length).to be > 16
    expect(PWN::Banner).not_to have_received(:mini_cells)
    expect([console.instance_variable_get(:@editor).text, console.instance_variable_get(:@editor).cursor]).to eq(['retained draft', 4])
  end

  it 'keeps a full connected maze and one-cell actors in native minimum and typical console layouts' do
    allow(PWN::Banner).to receive(:mini_names).and_return([:pacman])
    PWN::Config::Env[:ai] = { active: :ollama, providers: { ollama: { model: 'fixture' } } }
    [[100, 26], [120, 36]].each do |columns, rows|
      console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
      console.instance_variable_set(:@width, columns)
      console.instance_variable_set(:@height, rows)
      console.instance_variable_set(:@focus, :animation)
      allow(console).to receive(:put)
      allow(console).to receive(:box)
      allow(console).to receive(:mark_active)
      expect(console.draw_header('ollama', 'fixture')).to eq(10)
      game = console.instance_variable_get(:@banner_game)
      frame = game.step
      maze = frame[:state][:maze]
      expect(maze.length).to eq(8)
      expect(maze.map(&:length)).to all(eq(8))
      expect(maze[2...-2].map { |row| row[2...-2] }.join.count('#')).to be >= 4
      expect(game.cells(frame).flatten.count { |cell| cell[:foreground] == :red }).to eq(1)
      game.key(:right)
      expect(game.step[:state][:pacman]).to eq([2, 6])
    end
  end

  it 'grows both game canvas dimensions with the header without recursively shrinking settings' do
    allow(PWN::Banner).to receive(:mini_names).and_return([:falling_blocks])
    PWN::Config::Env[:ai] = { active: :ollama, providers: { ollama: { model: 'fixture', system_role_content: 'operator ' * 100, reasoning_effort: 'high' } } }
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.instance_variable_set(:@width, 120)
    console.instance_variable_set(:@height, 40)
    console.instance_variable_set(:@banner_activated, true)
    allow(console).to receive(:put)
    allow(console).to receive(:box)
    # Exercise layout and painting at the requested dimensions, not replay generation.
    cell = { glyph: '▀', foreground: :cyan, background: :black }.freeze
    allow(PWN::Banner).to receive(:mini_cells) { |opts| Array.new(opts.fetch(:height)) { Array.new(opts.fetch(:width), cell) } }
    height = console.draw_header('ollama', 'fixture')
    expect(height).to be > 10
    expect(console).to have_received(:box).with(0, 0, height, height, '')
    expect(PWN::Banner).to have_received(:mini_cells).with(hash_including(width: height - 2, height: height - 2))
    expect(console).to have_received(:put).with(height - 2, height - 2, '▀', nil)
    expect(console.instance_variable_get(:@header_spans).length + 3).to be <= height
    expect(console.header_lines('ollama', 'fixture', console.instance_variable_get(:@header_text_width)).join).to include('REASONING EFFORT: high')
  end

  it 'paints centered colored block cells inside the square without reusing theme pairs' do
    curses = double(has_colors?: true, start_color: nil, use_default_colors: nil, init_pair: nil, color_pairs: 256)
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: curses, getch: nil)
    allow(ENV).to receive(:key?).with('NO_COLOR').and_return(false)
    console.setup_colors
    expect(curses).to have_received(:init_pair).with(9, Curses::COLOR_CYAN, Curses::COLOR_BLACK)
    expect(curses).to have_received(:init_pair).with(16, Curses::COLOR_BLACK, Curses::COLOR_BLACK)
    allow(console).to receive(:put)
    allow(console).to receive(:banner_frame).with(8, cells: true).and_return([[{ glyph: '█', foreground: :cyan, background: :black }]])
    console.draw_banner(8)
    expect(console).to have_received(:put).with(4, 4, '█', 9)
    expect(console).to have_received(:put).with(8, 1, ' ' * 8, 16)
    oversized = Array.new(10) { Array.new(10) { { glyph: '▀', foreground: :yellow, background: :black } } }
    allow(console).to receive(:banner_frame).with(8, cells: true).and_return(oversized)
    calls = []
    allow(console).to receive(:put) { |*args| calls << args }
    console.draw_banner(8)
    expect(calls).to all(satisfy { |y, x, text, _pair| y.between?(1, 8) && x >= 1 && x + text.length <= 9 })
  end

  it 'paints both colors of touching blocks and preserves solid occupancy without color' do
    [256, 32, 16].each do |count|
      curses = double(has_colors?: true, start_color: nil, use_default_colors: nil, init_pair: nil, color_pairs: count)
      console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: curses, getch: nil)
      allow(ENV).to receive(:key?).with('NO_COLOR').and_return(false)
      console.setup_colors
      allow(console).to receive(:put)
      allow(console).to receive(:banner_frame).with(8, cells: true).and_return([[{ glyph: '▀', foreground: :cyan, background: :red }]])
      console.draw_banner(8)
      if count == 256
        palette = PWN::Runtime::REPL::AIConsole::Console::PALETTE
        pair = 17 + (palette.reject { |color| color == 'black' }.index('red') * 8)
        expect(curses).to have_received(:init_pair).with(pair, Curses::COLOR_CYAN, Curses::COLOR_RED)
        expect(console).to have_received(:put).with(4, 4, '▀', pair)
      else
        expect(console).to have_received(:put).with(4, 4, '█', nil)
      end
    end
  end

  it 'retains block glyphs without allocating color pairs under NO_COLOR or on limited palettes' do
    [true, false].each do |no_color|
      curses = double(has_colors?: true, start_color: nil, use_default_colors: nil, init_pair: nil, color_pairs: 16)
      console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: curses, getch: nil)
      allow(ENV).to receive(:key?).with('NO_COLOR').and_return(no_color)
      console.setup_colors
      expect(curses).not_to have_received(:init_pair).with(9, anything, anything)
      allow(console).to receive(:put)
      allow(console).to receive(:banner_frame).with(8, cells: true).and_return([[{ glyph: '█', foreground: :green, background: :black }]])
      console.draw_banner(8)
      expect(console).to have_received(:put).with(4, 4, '█', nil)
    end
  end

  it 'uses the same monotonic cadence and session selection for colored frames' do
    pry = Pry.new
    pry.config.pwn_ai_session_id = 'colored-session'
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: pry, input: StringIO.new, curses: nil, getch: nil)
    console.instance_variable_set(:@banner_activated, true)
    names = [:snake]
    allow(PWN::Banner).to receive(:mini_names).and_return(names)
    expect(names).to receive(:sample).twice.and_return(:snake)
    now = 100.0
    allow(Process).to receive(:clock_gettime).with(Process::CLOCK_MONOTONIC) { now }
    console.banner_frame(8, cells: true)
    seed = console.instance_variable_get(:@banner_seed)
    expect(seed).to be_a(Integer)
    expect(console.banner_frame(8, cells: true)).to eq(PWN::Banner.mini_cells(name: :snake, frame: 0, width: 8, height: 8, seed: seed, branding: false))
    now += 0.21
    expect(console.banner_frame(8, cells: true)).to eq(PWN::Banner.mini_cells(name: :snake, frame: 2, width: 8, height: 8, seed: seed, branding: false))
    expect(console.banner_frame(12, cells: true)).to eq(PWN::Banner.mini_cells(name: :snake, frame: 2, width: 12, height: 12, seed: seed, branding: false))
    expect(console.instance_variable_get(:@banner_seed)).to eq(seed)
    pry.config.pwn_ai_session_id = 'another-colored-session'
    console.banner_frame(8, cells: true)
    expect(console.instance_variable_get(:@banner_seed)).not_to eq(seed)
  end

  it 'samples Asteroids or Pac-Man once and caches the game-specific cadence outside the key path' do
    allow(PWN::Banner).to receive(:mini_cells).and_call_original
    %i[pacman asteroids].each do |name|
      pry = Pry.new
      pry.config.pwn_ai_session_id = 'fast-colored-session'
      console = PWN::Runtime::REPL::AIConsole::Console.new(pry: pry, input: StringIO.new, curses: nil, getch: nil)
      console.instance_variable_set(:@banner_activated, true)
      names = PWN::Banner.mini_names
      allow(PWN::Banner).to receive(:mini_names).and_return(names)
      expect(names).to receive(:sample).once.and_return(name)
      expect(PWN::Banner).to receive(:mini_frame_seconds).with(name: name).once.and_call_original
      now = 100.0
      allow(Process).to receive(:clock_gettime).with(Process::CLOCK_MONOTONIC) { now }
      console.banner_frame(8, cells: true)
      seed = console.instance_variable_get(:@banner_seed)
      now += 1.21
      if name == :pacman
        expect(console).to receive(:automatic_banner).with(8, now).twice.and_call_original
      else
        expect(PWN::Banner).to receive(:mini_cells).with(name: name, frame: 24, width: 8, height: 8, seed: seed, branding: false).twice.and_call_original
      end
      2.times { console.banner_frame(8, cells: true) }
    end
  end

  it 'wraps every header line and labels the system role' do
    previous = PWN::Config::Env[:ai]
    PWN::Config::Env[:ai] = { active: :ollama, providers: { ollama: { system_role_content: 'ethical operator ' * 12, temp: 0.2 } } }
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.instance_variable_set(:@width, 36)
    lines = console.header_lines('ollama', 'qwen')
    expect(lines.length).to be > 2
    joined = lines.join(' ').gsub(/\s+/, ' ')
    expect(joined).to include('SYSTEM ROLE CONTENT: ethical operator')
    expect(joined).to include('PROVIDER (ENGINE): ollama MODEL: qwen')
    expect(joined).not_to match(/\brole ethical/)
  ensure
    PWN::Config::Env[:ai] = previous
  end

  it 'refreshes text and banner geometry when a model string is changed in place' do
    PWN::Config::Env[:ai] = { active: +'ollama', providers: { ollama: { model: +'before' } } }
    screen = double(erase: nil, refresh: nil, setpos: nil, addstr: nil)
    curses = double(lines: 50, cols: 120)
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: curses, getch: nil)
    console.instance_variable_set(:@screen, screen)
    console.draw
    old_height = console.instance_variable_get(:@header_pane_height)
    PWN::Config::Env[:ai][:providers][:ollama][:model].replace('new-model-' * 90)
    console.draw
    expect(console.instance_variable_get(:@header_lines).join).to include('new-model-')
    expect(console.instance_variable_get(:@header_pane_height)).to be > old_height
  end

  it 'reuses wrapped settings until the width or values change' do
    PWN::Config::Env[:ai] = { active: :ollama, providers: { ollama: { system_role_content: 'long role ' * 500 } } }
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.instance_variable_set(:@width, 80)
    lines = console.header_lines('ollama', 'fixture')
    expect(console.header_lines('ollama', 'fixture')).to equal(lines)
    expect(console.header_lines('ollama', 'fixture', 40)).not_to equal(lines)
    PWN::Config::Env[:ai][:providers][:ollama][:temp] = 0.3
    expect(console.header_lines('ollama', 'fixture').join).to include('TEMP: 0.3')
  end

  it 'draws the complete settings by growing the header and preserves label colors across wraps and resize' do
    PWN::Config::Env[:runtime] = { repl: { aiconsole: { theme: { category: 'magenta', header: 'white' } } } }
    PWN::Config::Env[:ai] = { active: :ollama,
                              providers: { ollama: { system_role_content: 'operator ' * 35, temp: 0.2, max_tokens: 1024,
                                                     max_prompt_length: 2048, reasoning_effort: 'high' } } }
    screen = double(erase: nil, refresh: nil, setpos: nil, addstr: nil)
    curses = double(lines: 48, cols: 80)
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: curses, getch: nil)
    console.instance_variable_set(:@screen, screen)
    painted = []
    allow(console).to receive(:put).and_wrap_original do |method, *args|
      painted << args
      method.call(*args)
    end
    [[80, 48], [48, 60], [160, 48]].each do |columns, rows|
      allow(curses).to receive_messages(lines: rows, cols: columns)
      painted.clear
      console.draw
      lines = console.header_lines('ollama', PWN::Runtime::REPL.pwn_ai_engine_model(engine: 'ollama'), console.instance_variable_get(:@header_text_width))
      text_column = console.instance_variable_get(:@header_text_column)
      header = painted.select { |y, x, _text, _color| y >= 2 && y < lines.length + 2 && x >= text_column && x < columns - 2 }
      actual = header.group_by(&:first).values.map { |row| row.map { |entry| entry[2] }.join }
      expect(actual).to eq(lines)
      expect(header.select { |entry| entry[3] == console.tone(:category) }.map { |entry| entry[2] }.join).to include('SYSTEM ROLE CONTENT:', 'MAX PROMPT LENGTH:', 'REASONING EFFORT:')
      expect(header.select { |entry| entry[3] == console.tone(:header) }.map { |entry| entry[2] }.join).to include('operator', '1024', 'high')
      expect(console.instance_variable_get(:@page_size)).to be >= 1
    end
    console.header_lines('ollama', 'fixture', 35)
    labels = []
    console.instance_variable_get(:@header_spans).each do |row|
      row.each { |role, text| labels << text if role == :category }
    end
    expect(labels.join).to include('MAX PROMPT LENGTH:')
    expect(labels).not_to include(a_string_including('MAX PROMPT LENGTH:'))
    console.handle("\u000f")
    console.draw
    console.handle(:end)
    painted.clear
    console.draw
    expect(painted.select { |entry| entry[3] == console.tone(:category) }.map { |entry| entry[2] }.join).to include('REQUEST', 'TOKENS', 'SYSTEM ROLE CONTENT:', 'REASONING EFFORT:')
    expect(painted.select { |entry| entry[3] == console.tone(:header) }.map { |entry| entry[2] }.join).to include('1024', 'high')
  end

  it 'bounds long settings at every usable size and exposes the full text without sacrificing the draft' do
    PWN::Config::Env[:ai] = { active: :ollama, providers: { ollama: { system_role_content: "#{'operator ' * 500}ROLE END", temp: 0.2 } } }
    screen = double(erase: nil, refresh: nil, setpos: nil, addstr: nil)
    curses = double(lines: 24, cols: 80)
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: curses, getch: nil)
    console.instance_variable_set(:@screen, screen)
    editor = console.instance_variable_get(:@editor)
    editor.replace('retained draft')
    rectangles = []
    allow(console).to receive(:box).and_wrap_original do |method, *args|
      rectangles << args
      method.call(*args)
    end
    [[160, 48], [80, 24], [48, 14]].each do |columns, rows|
      allow(curses).to receive_messages(lines: rows, cols: columns)
      rectangles.clear
      console.draw
      expect(console.instance_variable_get(:@page_size)).to be >= 1
      expect(rectangles).to all(satisfy { |top, _left, height| height >= 3 && top + height <= rows - 1 })
    end
    console.add(:assistant, 'latest evidence')
    expect(console.timeline_rows(40).last[1]).to include('latest evidence')
    console.handle("\u000f")
    console.draw
    expect(screen).to have_received(:addstr).with(a_string_including('STATUS'))
    console.handle(:end)
    console.draw
    expect(screen).to have_received(:addstr).with(a_string_including('ROLE END')).at_least(:once)
    console.handle('x')
    console.handle("\r")
    console.handle("\e")
    expect(editor.text).to eq('retained draft')
  end

  it 'persists requests through Pry history and searches the same file in a fresh console' do
    File.write(@history_path, "existing request\n/input legacy hidden\n")
    @request_history.load
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.seed_request_history
    allow(console).to receive(:start_request)
    console.submit('durable alpha request')
    expect(File.read(@history_path)).to include("durable alpha request\n")
    console.submit('durable alpha request')
    Pry.history << 'durable alpha request'
    console.submit('/input excluded secret')
    console.submit('  /input excluded secret')
    expected = "existing request\n/input legacy hidden\ndurable alpha request\n"
    expect(File.read(@history_path)).to eq(expected)
    reloaded = Pry::History.new(file_path: @history_path)
    reloaded.load
    allow(Pry).to receive(:history).and_return(reloaded)
    fresh = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    fresh.seed_request_history
    fresh.instance_variable_get(:@editor).place('unsent draft', 2)
    fresh.handle(:up)
    expect(fresh.instance_variable_get(:@editor).text).to eq('durable alpha request')
    fresh.handle(:up)
    expect(fresh.instance_variable_get(:@editor).text).to eq('existing request')
    fresh.handle(:down)
    fresh.handle(:down)
    expect([fresh.instance_variable_get(:@editor).text, fresh.instance_variable_get(:@editor).cursor]).to eq(['unsent draft', 2])
    fresh.handle("\u0012")
    'alpha'.each_char { |char| fresh.handle(char) }
    fresh.handle("\r")
    expect(fresh.instance_variable_get(:@editor).text).to eq('durable alpha request')
    fresh.handle("\u000c")
    expect(File.read(@history_path)).to eq(expected)
    fresh.handle("\u0012")
    'hidden'.each_char { |char| fresh.handle(char) }
    expect(fresh.instance_variable_get(:@editor).search[:match]).to be_nil
  end

  it 'selects broadcast and debate targets explicitly, escapes missions, and restores the exact draft cursor' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    swarm = PWN::Runtime::REPL::AISwarm::Controller.new(session_id: 'fixture')
    console.instance_variable_set(:@swarm, swarm)
    allow(PWN::AI::Agent::Swarm).to receive(:personas).and_return(scout: { role: 'Inspect' }, critic: { role: 'Critique' })
    allow(swarm).to receive(:execute).and_return(ok: true, job_id: 'fixture')
    editor = console.instance_variable_get(:@editor)
    editor.place("--names\nquoted 'mission'", 4)
    console.handle("\u0007")
    console.handle('d')
    expect(console.instance_variable_get(:@workspace)[:notice]).to include('at least 2')
    [' ', 'j', ' ', 'b'].each { |key| console.handle(key) }
    expect(swarm).not_to have_received(:execute)
    expect(console.swarm_content.join).to include("--names\nquoted 'mission'")
    console.handle("\r")
    expect(swarm).to have_received(:execute).with(include(line: Shellwords.join(['/swarm', 'broadcast', '--names', 'scout,critic', '--', editor.text])))
    console.handle("\t")
    console.handle('d')
    console.handle("\r")
    expect(swarm).to have_received(:execute).with(include(line: Shellwords.join(['/swarm', 'debate', 'scout,critic', '--', editor.text])))
    console.handle("\u0007")
    expect([editor.text, editor.cursor]).to eq(["--names\nquoted 'mission'", 4])
  ensure
    swarm&.close
  end

  it 'handles empty rosters, new persona prompts, errors and no-job navigation without submitting a mission' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    swarm = PWN::Runtime::REPL::AISwarm::Controller.new(session_id: 'fixture')
    console.instance_variable_set(:@swarm, swarm)
    allow(PWN::AI::Agent::Swarm).to receive(:personas).and_return({})
    allow(swarm).to receive(:execute).and_return(ok: false, error: 'fixture spawn failed')
    console.handle("\u0007")
    expect(console.swarm_content.join).to include('No agents')
    "nscout\rInspect evidence\r".each_char { |key| console.handle(key) }
    expect(swarm).not_to have_received(:execute)
    console.handle("\r")
    expect(console.instance_variable_get(:@workspace)[:notice]).to eq('fixture spawn failed')
    console.handle("\t")
    expect(console.swarm_content.join).to include('No jobs yet')
    ['s', 'c', "\r", "\e", "\e"].each { |key| console.handle(key) }
    expect(console.instance_variable_get(:@workspace)).to be_nil
    expect(swarm).to have_received(:execute).once
  ensure
    swarm&.close
  end

  it 'clears only the displayed session on Ctrl+L even while busy' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    editor = console.instance_variable_get(:@editor)
    editor.preload(['retained request'])
    editor.replace('draft')
    console.add(:assistant, 'visible evidence')
    allow(console).to receive(:busy?).and_return(true)
    allow(console).to receive(:clear_view).and_call_original
    console.instance_variable_get(:@usage).record(usage: { input_tokens: 123, output_tokens: 45 })
    usage = console.instance_variable_get(:@usage).snapshot
    expect(PWN::AI::Sessions).not_to receive(:append)
    console.handle("\u000c")
    expect(console).to have_received(:clear_view)
    expect(console.timeline_rows(60).join).not_to include('visible evidence')
    expect(console.instance_variable_get(:@usage).snapshot).to eq(usage)
    expect(editor.text).to eq('draft')
    console.handle(:up)
    expect(editor.text).to eq('retained request')
  end

  it 'searches local request history incrementally, accepts without sending and cancels with cursor restored' do
    screen = double(erase: nil, refresh: nil, setpos: nil, addstr: nil)
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: double(lines: 30, cols: 100), getch: nil)
    console.instance_variable_set(:@screen, screen)
    editor = console.instance_variable_get(:@editor)
    editor.preload(['older alpha', '/input hidden alpha', 'newer alpha', 'beta'])
    editor.place('original draft', 3)
    expect(console).not_to receive(:submit)
    console.handle("\u0012")
    'alpha'.each_char { |char| console.handle(char) }
    console.draw
    expect(screen).to have_received(:addstr).with(a_string_including('alpha')).at_least(:once)
    expect(screen).to have_received(:addstr).with(a_string_including('newer alpha')).at_least(:once)
    console.handle("\u0012")
    console.handle("\r")
    expect(editor.text).to eq('older alpha')
    console.handle(:up)
    expect(editor.text).to eq('beta')
    console.handle(:down)
    expect(editor.text).to eq('older alpha')
    editor.place('original draft', 3)
    console.handle("\u0012")
    'missing'.each_char { |char| console.handle(char) }
    console.draw
    expect(screen).to have_received(:addstr).with(a_string_including('no match')).at_least(:once)
    console.handle("\u007f")
    console.handle("\e")
    expect([editor.text, editor.cursor]).to eq(['original draft', 3])
  end

  it 'reads application and kitty arrow sequences as history keys' do
    reader, writer = IO.pipe
    writer.write("\eOA\e[1;1B")
    writer.close
    keyboard = PWN::Runtime::REPL::AIConsole::Keyboard.new(reader)
    expect(keyboard.call).to eq(:up)
    expect(keyboard.call).to eq(:down)
  ensure
    reader&.close
  end

  it 'does not retain tool input in recall history' do
    editor = PWN::Runtime::REPL::AIConsole::Editor.new
    editor.replace('previous task')
    editor.submit
    editor.replace('/input secret tool response')
    editor.submit
    editor.recall(:up)
    expect(editor.text).to eq('previous task')
  end

  it 'flushes an unterminated dependency prompt through the event queue without terminal control bytes' do
    queue = Queue.new
    output = PWN::Runtime::REPL::AIConsole::EventIO.new(queue)
    output.write('Tool asks: value? ')
    output.flush
    expect(queue.size).to eq(1)
  end

  it 'pages above the current viewport on the first PgUp and pins that position for incoming output' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.instance_variable_set(:@total_rows, 100)
    console.instance_variable_set(:@page_size, 20)
    console.handle(:page_up)
    expect(console.instance_variable_get(:@scroll)).to eq(60)
    console.add(:notice, 'new output')
    expect(console.instance_variable_get(:@scroll)).to eq(60)
    console.handle(:page_down)
    expect(console.instance_variable_get(:@scroll)).to be_nil
  end

  it 'toggles the active pane so session arrows, Home and End scroll without changing the draft' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    editor = console.instance_variable_get(:@editor)
    editor.place('kept draft', 4)
    console.instance_variable_set(:@total_rows, 100)
    console.instance_variable_set(:@page_size, 20)
    console.instance_variable_set(:@unseen, 3)
    console.handle(:up)
    expect(editor.text).to eq('kept draft')
    expect(console.instance_variable_get(:@scroll)).to be_nil
    console.handle("\u0018")
    expect(console.instance_variable_get(:@focus)).to eq(:session)
    console.handle(:up)
    expect(console.instance_variable_get(:@scroll)).to eq(79)
    console.handle("\u0010")
    expect(console.instance_variable_get(:@scroll)).to eq(78)
    console.handle(:home)
    expect(console.instance_variable_get(:@scroll)).to eq(0)
    console.handle(:end)
    expect(console.instance_variable_get(:@scroll)).to be_nil
    console.handle(:page_up)
    expect(console.instance_variable_get(:@scroll)).to eq(60)
    console.handle(:page_down)
    expect(console.instance_variable_get(:@scroll)).to be_nil
    console.handle(:page_down)
    expect(console.instance_variable_get(:@scroll)).to be_nil
    console.handle(:home)
    expect(console.instance_variable_get(:@scroll)).to eq(0)
    console.handle(:page_up)
    expect(console.instance_variable_get(:@scroll)).to eq(0)
    expect(console.instance_variable_get(:@unseen)).to eq(0)
    console.handle(:end)
    console.handle(:up)
    console.handle(:down)
    expect(console.instance_variable_get(:@scroll)).to be_nil
    expect([editor.text, editor.cursor]).to eq(['kept draft', 4])
    console.handle("\n")
    expect(console.instance_variable_get(:@focus)).to eq(:mission)
    expect(editor.text).to eq('kept draft')
    console.handle("\u0018")
    console.handle('x')
    expect(console.instance_variable_get(:@focus)).to eq(:mission)
    expect(editor.text).to eq('keptx draft')
    console.handle(:up)
    expect(console.instance_variable_get(:@scroll)).to be_nil
    expect(console.instance_variable_get(:@focus)).to eq(:mission)
  end

  it 'marks the active pane and parks the cursor in the session when that pane is selected' do
    screen = double(erase: nil, refresh: nil, setpos: nil, addstr: nil, attron: nil)
    allow(screen).to receive(:attron).and_yield
    curses = double(lines: 36, cols: 120)
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: curses, getch: nil)
    console.instance_variable_set(:@screen, screen)
    painted = []
    allow(console).to receive(:put) { |*args| painted << args }
    console.draw
    expect(painted.map { |row| row[2] }.join).to include('MISSION CONTROL · active')
    expect(painted.map { |row| row[2] }.join).not_to include('SESSION  · active')
    expect(screen).to have_received(:attron).with(Curses::A_REVERSE).at_least(:once)
    console.handle("\u0018")
    painted.clear
    console.draw
    expect(painted.map { |row| row[2] }.join).to include('SESSION  · active')
    expect(screen).to have_received(:setpos).with(a_kind_of(Integer), 2)
    console.handle("\u0014")
    painted.clear
    console.draw
    expect(painted.map { |row| row[2] }.join).to include(' PLAY ')
    expect(painted.map { |row| row[2] }.join).not_to include('MISSION CONTROL · active')
    expect(screen).to have_received(:setpos).with(1, 1)
    allow(curses).to receive_messages(lines: 24, cols: 80)
    console.draw
    expect(console.instance_variable_get(:@focus)).to eq(:mission)
  end

  it 'shows only the white rabbit before the first animation focus without computing games' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    expect(PWN::Banner).not_to receive(:mini_cells)
    expect(PWN::Banner).not_to receive(:mini_frame)
    expect(PWN::Banner::MiniGame).not_to receive(:new)
    first = console.banner_frame(8, cells: true)
    expect(first.flatten.map { |cell| cell[:foreground] }.uniq).to eq([:white])
    expect(first.flatten.count { |cell| cell[:glyph] != ' ' }).to be > 16
    console.instance_variable_set(:@header_pane_height, 10)
    console.handle("\u0014")
    expect(console.banner_frame(8, cells: true)).to eq(first)
    expect(console.banner_frame(8).join).not_to match(/[PWN]/)
  end

  it 'uses fine two by four text dots without terminal image output' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    [8, 12, 16, 18].each do |size|
      glyphs = console.banner_frame(size, cells: true).flatten.map { |cell| cell[:glyph] }
      expect(glyphs).to all(match(/\A[ \u2801-\u28ff]\z/))
      expect(glyphs.uniq.length).to be > 4
    end
    source = File.read(File.expand_path('../../../../../lib/pwn/runtime/repl/ai_console.rb', __dir__))
    expect(source).not_to include('graphics_response?', '\\e_G')
  end

  it 'area-filters fractional source pixels instead of losing a bend to point sampling' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    expect(console.rabbit_coverage([0b10, 0b01], 2, [0, 0, 1, 1])).to eq(0.5)
    expect(console.rabbit_coverage([0b10, 0b01], 2, [0.25, 0, 0.75, 0.5])).to eq(0.5)
    expect(console.rabbit_coverage([0b10, 0b01], 2, [0, 0, 0.5, 0.5])).to eq(1.0)
    expect(console.rabbit_coverage([0b10, 0b01], 2, [0.5, 0, 1, 0.5])).to eq(0.0)
  end

  it 'derives every source row from WhiteRabbit.get and preserves the native art without labels' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    source = PWN::Banner::WhiteRabbit.get.uncolorize
    expect(PWN::Banner::WhiteRabbit).to receive(:get).once.and_return(source)
    rows = source.lines.map { |row| row.sub('R.I.P. Houdini', '').sub('pwn', '').rstrip }.reject(&:empty?).map { |row| row[8..] }
    expect(console.rabbit_source).to eq(rows)
    expect(rows.join.chars.uniq - PWN::Runtime::REPL::AIConsole::Console::RABBIT_STROKES.keys).to be_empty
    [22, 34, 64].each do |size|
      art = console.banner_frame(size)
      top = (size - rows.length) / 2
      left = (size - rows.map(&:length).max) / 2
      rows.each_with_index { |row, y| expect(art[top + y][left, row.length]).to eq(row) }
      expect(art.join).not_to match(/pwn|Houdini|\e/)
    end
  end

  it 'contains the rabbit with centered aspect-correct padding across tiny resizes' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    expect(PWN::Banner::MiniGame).not_to receive(:new)
    expect(console.banner_frame(0, cells: true)).to eq([])
    [1, 2, 3, 5, 8, 12, 13, 14, 16, 18, 8].each do |size|
      cells = console.banner_frame(size, cells: true)
      expect(cells.length).to eq(size)
      expect(cells.map(&:length)).to all(eq(size))
      expect(cells.flatten.map { |cell| [cell[:foreground], cell[:background]] }.uniq).to eq([%i[white black]])
      points = []
      cells.each_with_index do |row, y|
        row.each_with_index do |cell, x|
          next if cell[:glyph] == ' '

          mask = cell[:glyph] == ' ' ? 0 : cell[:glyph].ord - 0x2800
          expect(mask).not_to be_nil
          [[0, 0, 1], [0, 1, 2], [0, 2, 4], [0, 3, 64], [1, 0, 8], [1, 1, 16], [1, 2, 32], [1, 3, 128]].each do |dx, dy, bit|
            points << [(x * 2) + dx, (y * 4) + dy] if mask.anybits?(bit)
          end
        end
      end
      expect(points).not_to be_empty
      next if size < 8

      xs, ys = points.transpose
      ratio = console.rabbit_source.map(&:length).max.fdiv(console.rabbit_source.length * 2)
      expect((xs.max - xs.min + 1).fdiv(ys.max - ys.min + 1)).to be_within(0.1).of(ratio)
      expect((xs.min - ((size * 2) - 1 - xs.max)).abs).to be <= 2
      expect((ys.min - ((size * 4) - 1 - ys.max)).abs).to be <= 2
      expect(points.length).to be > size * 3
      expect(cells.flatten.map { |cell| cell[:glyph] }.uniq.length).to be > 4
      expect(console.banner_frame(size, cells: true)).to equal(cells)
    end
  end

  it 'paints only white with a 64-pair palette and keeps rabbit geometry in monochrome' do
    [false, true].each do |no_color|
      curses = double(has_colors?: true, start_color: nil, use_default_colors: nil, init_pair: nil, color_pairs: 64)
      console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: curses, getch: nil)
      allow(ENV).to receive(:key?).with('NO_COLOR').and_return(no_color)
      allow(PWN::Banner).to receive(:mini_names).and_return([:falling_blocks])
      console.setup_colors
      painted = []
      allow(console).to receive(:put) { |*args| painted << args }
      console.draw_banner(8)
      ink = painted.reject { |_, _, glyph, _| glyph.strip.empty? }
      expect(ink).not_to be_empty
      white = 9 + PWN::Runtime::REPL::AIConsole::Console::PALETTE.index('white')
      expect(ink.map(&:last).uniq).to eq([no_color ? nil : white])
      expect(ink.map { |_, _, glyph, _| glyph }).to all(match(/[\u2801-\u28ff]/))
    end
  end

  it 'activates once on actual focus, cycles games and never restores the splash on return' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    allow(PWN::Banner).to receive(:mini_names).and_return(%i[snake pacman])
    allow(Process).to receive(:clock_gettime).and_return(10.0)
    splash = console.banner_frame(8, cells: true)
    console.instance_variable_set(:@header_pane_height, 10)
    2.times { console.handle("\u0014") }
    console.banner_frame(8, cells: true)
    game = console.instance_variable_get(:@banner_game)
    expect(game).to be_a(PWN::Banner::MiniGame)
    console.handle("\e")
    expect(console.banner_frame(8, cells: true)).not_to eq(splash)
    2.times { console.handle("\u0018") }
    console.banner_frame(8, cells: true)
    expect(console.instance_variable_get(:@banner_game)).to equal(game)
    name = console.instance_variable_get(:@banner_name)
    console.handle("\u0007")
    console.banner_frame(8, cells: true)
    expect(console.instance_variable_get(:@banner_name)).not_to eq(name)
    expect(console.instance_variable_get(:@banner_game)).not_to equal(game)
    console.handle("\e")
    expect(console.banner_frame(12, cells: true)).not_to eq(console.rabbit_cells(12))
  end

  it 'does not activate games when the pane is hidden or focus keys belong to a modal' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    expect(PWN::Banner::MiniGame).not_to receive(:new)
    4.times { console.handle("\u0014") }
    expect(console.instance_variable_get(:@banner_activated)).to be_nil
    console.instance_variable_set(:@header_pane_height, 10)
    console.instance_variable_set(:@details, 0)
    expect(console).to receive(:handle_details).with("\u0018")
    console.handle("\u0018")
    expect(console.banner_frame(8, cells: true)).to eq(console.rabbit_cells(8))
  end

  it 'cycles mission, session and visible animation with both shortcuts without changing the draft' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    editor = console.instance_variable_get(:@editor)
    editor.place('kept draft', 4)
    console.instance_variable_set(:@header_pane_height, 10)
    console.banner_frame(8, cells: true)
    console.handle("\u0014")
    console.handle("\u0018")
    expect(console.instance_variable_get(:@focus)).to eq(:animation)
    console.banner_frame(8, cells: true)
    game = console.instance_variable_get(:@banner_game)
    expect(game).to receive(:key).with(:up)
    expect(game).to receive(:key).with(' ')
    console.handle(:up)
    console.handle(' ')
    expect([editor.text, editor.cursor]).to eq(['kept draft', 4])
    console.handle("\u0014")
    expect(console.instance_variable_get(:@focus)).to eq(:mission)
    expect([editor.text, editor.cursor]).to eq(['kept draft', 4])
  end

  it 'paints an Asteroids turn on the next draw without waiting for its physics tick' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.banner_frame(8, cells: true)
    console.instance_variable_set(:@banner_name, :asteroids)
    console.instance_variable_set(:@banner_frame_seconds, 0.05)
    console.instance_variable_set(:@focus, :animation)
    first = console.playable_banner(8, 10.001)
    console.handle(:left)
    expect(console.playable_banner(8, 10.002)).not_to eq(first)
    expect(console.playable_banner(8, 10.003)).to eq(console.playable_banner(8, 10.002))
    console.instance_variable_set(:@banner_game_frame, { state: { explosion: 12 } })
    game = console.instance_variable_get(:@banner_game)
    expect(game).not_to receive(:step)
    16.times { console.handle(:up) }
    console.playable_banner(8, 10.004)
  end

  it 'waits for Snake input and routes timed turns across the full pane instead of restarting' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.banner_frame(8, cells: true)
    console.instance_variable_set(:@banner_name, :snake)
    console.instance_variable_set(:@banner_frame_seconds, 0.1)
    console.instance_variable_set(:@focus, :animation)
    first = console.playable_banner(8, 10.0)
    40.times { |tick| expect(console.playable_banner(8, 10.05 + (tick * 0.1))).to eq(first) }
    game = console.instance_variable_get(:@banner_game)
    frames = []
    allow(game).to(receive(:step).and_wrap_original { |method| method.call.tap { |frame| frames << frame } })
    console.handle(:right)
    console.playable_banner(8, 15.0)
    head = frames.last[:state][:body].first
    console.handle(:up)
    console.playable_banner(8, 15.05)
    expect(frames.length).to eq(1)
    console.playable_banner(8, 15.21)
    expect(frames.last[:state][:body].first).to eq([head[0], head[1] - 1])
    console.handle(:right)
    console.playable_banner(8, 15.41)
    expect(frames.last[:state][:body].first).to eq([head[0] + 1, head[1] - 1])
    expect(game.instance_variable_get(:@width)).to eq(8)
    expect(frames.last[:rows].drop(1).map(&:length)).to all(eq(16))
    expect(console.instance_variable_get(:@editor).text).to eq('')
  end

  it 'cycles games with Ctrl+G only in animation focus and preserves swarm and modal priorities' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.banner_frame(8, cells: true)
    console.instance_variable_set(:@banner_name, :falling_blocks)
    console.instance_variable_set(:@focus, :animation)
    editor = console.instance_variable_get(:@editor)
    editor.place('kept draft', 4)
    %i[snake pacman asteroids galaga frogger falling_blocks].each do |name|
      console.handle("\u0007")
      expect(console.instance_variable_get(:@banner_name)).to eq(name)
      expect(console.instance_variable_get(:@workspace)).to be_nil
      console.banner_frame(8, cells: true)
      expect(console.instance_variable_get(:@banner_game).instance_variable_get(:@name)).to eq(name.to_s)
      expect(console.footer_text).to include('^G=next game')
      expect(console.footer_text).to include('↑↓←→ start/steer · ● power') if name == :pacman
      expect(console.footer_text).to include('↑↓←→ move · Space=fire') if name == :galaga
      expect(console.footer_text).to include('↑↓←→ hop · logs → goals') if name == :frogger
      expect(console.operation_lines.join).to include('^S swarm')
    end
    console.instance_variable_set(:@details, 0)
    expect(console).to receive(:handle_details).with("\u0007")
    console.handle("\u0007")
    console.instance_variable_set(:@details, nil)
    editor.search_history
    expect(console).to receive(:handle_search).with("\u0007")
    console.handle("\u0007")
    editor.finish_search
    console.handle("\u0013")
    expect(console.instance_variable_get(:@workspace)).to be_a(Hash)
    console.handle("\u0007")
    expect(console.instance_variable_get(:@workspace)).to be_nil
    expect(console.instance_variable_get(:@banner_name)).to eq(:falling_blocks)
    console.handle("\e")
    console.handle("\u0007")
    expect(console.instance_variable_get(:@workspace)).to be_a(Hash)
    expect([editor.text, editor.cursor]).to eq(['kept draft', 4])
  end

  it 'delivers timed Pac-Man buffered arrows without consuming the mission draft or speeding up on repeats' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.banner_frame(8, cells: true)
    console.instance_variable_set(:@banner_name, :pacman)
    console.instance_variable_set(:@banner_seed, 9)
    console.instance_variable_set(:@banner_frame_seconds, 0.1)
    console.instance_variable_set(:@focus, :animation)
    editor = console.instance_variable_get(:@editor)
    editor.place('kept draft', 4)
    console.playable_banner(7, 10.01)
    console.handle(:right)
    console.playable_banner(7, 10.11)
    expect(console.instance_variable_get(:@banner_game_frame)[:state][:pacman]).to eq([2, 5])
    console.handle(:up)
    10.times { console.playable_banner(7, 10.12) }
    expect(console.instance_variable_get(:@banner_game_frame)[:state][:pacman]).to eq([2, 5])
    [10.21, 10.31, 10.41, 10.51, 10.61, 10.71].each { |time| console.playable_banner(7, time) }
    expect(console.instance_variable_get(:@banner_game_frame)[:state][:pacman]).to eq([3, 4])
    console.handle("\e")
    expect([editor.text, editor.cursor]).to eq(['kept draft', 4])
    expect(console.instance_variable_get(:@focus)).to eq(:mission)
  end

  it 'returns to the unchanged automatic animation when focus leaves the game' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    allow(Process).to receive(:clock_gettime).and_return(10.0)
    console.instance_variable_set(:@banner_activated, true)
    automatic = console.banner_frame(8, cells: true)
    console.instance_variable_set(:@header_pane_height, 10)
    2.times { console.handle("\u0014") }
    expect(console.banner_frame(8, cells: true)).not_to eq(automatic)
    console.handle("\u0018")
    expect(console.banner_frame(8, cells: true)).to eq(automatic)
    console.instance_variable_set(:@header_pane_height, nil)
    2.times { console.handle("\u0014") }
    expect(console.instance_variable_get(:@focus)).to eq(:mission)
  end

  it 'streams the new arcade demos on the UI owner without a synchronous full replay build' do
    %i[pacman galaga frogger].each do |name|
      console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
      console.instance_variable_set(:@banner_activated, true)
      allow(PWN::Banner).to receive(:mini_names).and_return([name])
      allow(Process).to receive(:clock_gettime).and_return(10.0)
      expect(PWN::Banner).not_to receive(:mini_cells)
      first = console.banner_frame(32, cells: true)
      demo = console.instance_variable_get(:@banner_demo)
      expect(demo).to be_a(PWN::Banner::MiniGame)
      expect(console.instance_variable_get(:@banner_demo_frame)[:state][:started]).to be true
      expect(first.map(&:length)).to all(eq(32))
      expect(console.banner_frame(32, cells: true)).to eq(first)
      allow(Process).to receive(:clock_gettime).and_return(10.2)
      console.banner_frame(32, cells: true)
      expect(console.instance_variable_get(:@banner_demo)).to equal(demo)
      console.instance_variable_set(:@focus, :animation)
      console.banner_frame(32, cells: true)
      expect(console.instance_variable_get(:@banner_game)).not_to equal(demo)
      expect(console.instance_variable_get(:@banner_game_frame)[:state][:started]).to be false
    end
  end

  it 'keeps modal, search and cancellation priority above animation controls' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.instance_variable_set(:@focus, :animation)
    editor = console.instance_variable_get(:@editor)
    editor.place('draft', 2)
    game = double(key: nil)
    console.instance_variable_set(:@banner_game, game)
    console.instance_variable_set(:@details, 0)
    expect(console).to receive(:handle_details).with(:up)
    console.handle(:up)
    console.instance_variable_set(:@details, nil)
    console.instance_variable_set(:@model_prompt, {})
    expect(console).to receive(:handle_model_prompt).with(' ')
    console.handle(' ')
    console.instance_variable_set(:@model_prompt, nil)
    allow(console).to receive(:busy?).and_return(true)
    expect(console).to receive(:cancel)
    console.handle("\u0003")
    console.handle("\u0012")
    expect(editor.search).not_to be_nil
    expect(console.instance_variable_get(:@focus)).to eq(:mission)
    expect(game).not_to have_received(:key)
    expect([editor.text, editor.cursor]).to eq(['draft', 2])
  end

  it 'preserves bracketed paste and the mission cursor when leaving animation focus' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    editor = console.instance_variable_get(:@editor)
    editor.place('draft', 2)
    console.instance_variable_set(:@focus, :animation)
    [:paste_start, ' ', "\n", 'x', :paste_end].each { |key| console.handle(key) }
    expect(editor.text).to eq("dr \nxaft")
    expect(editor.cursor).to eq(5)
    expect(console.instance_variable_get(:@focus)).to eq(:mission)
  end

  it 'toggles the pane with Ctrl+T and opens swarm with Ctrl+S' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.handle("\u0014")
    expect(console.instance_variable_get(:@focus)).to eq(:session)
    console.handle("\u0013")
    expect(console.instance_variable_get(:@workspace)).to be_a(Hash)
    console.handle("\u0013")
    expect(console.instance_variable_get(:@workspace)).to be_nil
  end

  it 'wraps the footer inside the window and omits the composer hint line' do
    screen = double(erase: nil, refresh: nil, setpos: nil, addstr: nil)
    curses = double(lines: 24, cols: 48)
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: curses, getch: nil)
    console.instance_variable_set(:@screen, screen)
    painted = []
    allow(console).to receive(:put) { |*args| painted << args }
    console.draw
    text = painted.map { |row| row[2].to_s }.join("\n")
    expect(text).not_to include('^X pane')
    expect(text).to include('^T=toggle pane', '^S=swarm', 'Shift+Enter=newline', 'Enter=send')
    footer = painted.select { |row| row[2].to_s.include?('^T=toggle pane') || row[2].to_s.include?('Enter=send') || row[2].to_s.include?('/ menu') }
    expect(footer.length).to be > 1
    expect(footer).to all(satisfy { |_y, _x, line, _color| console.width(line) <= 46 })
    console.handle("\u0014")
    painted.clear
    console.draw
    session = painted.map { |row| row[2].to_s }.join
    expect(session).to include('↑↓ scroll · HOME · PGUP · PGDN · END')
    expect(session).not_to include('↑↓ history')
  end

  it 'wraps at words without discarding code whitespace or splitting graphemes' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    expect(console.wrap('some evidence', 12)).to eq(['some ', 'evidence'])
    text = "  code  evidence\n界e\u0301🙂abcdef  "
    rows = console.wrap(text, 8)
    expect(rows.join).to eq(text.delete("\n"))
    expect(rows).to all(satisfy { |row| console.width(row) <= 8 })
    expect(rows.join.scan(/\X/)).to eq(text.delete("\n").scan(/\X/))
    expect(console.wrap('abcdefghij', 4)).to eq(%w[abcd efgh ij])
    expect(console.wrap("a\n\n", 4)).to eq(['a', '', ''])
    expect(console.wrap('👩‍💻界', 2)).to eq(['👩‍💻', '界'])
    expect(console.width('👩‍💻')).to eq(2)
  end

  it 'shows observed elapsed time, completed tools, event timestamps and pinned new output' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    allow(Process).to receive(:clock_gettime).with(Process::CLOCK_MONOTONIC).and_return(10.0, 12.5, 14.0)
    allow(Time).to receive(:now).and_return(Time.utc(2026, 1, 2, 3, 4, 5))
    console.begin_request_metrics
    console.add(:task, 'task summary, not a completed tool')
    console.add(:tool, "shell\n{}")
    console.add(:result, 'observed result')
    expect(console.elapsed).to eq('2.5s')
    expect(console.operation_lines.join(' ')).to include('Completed tools 1', 'Events 3', 'LAST TOOL', 'shell')
    expect(console.timeline_rows(40).map(&:last).join).to include('03:04:05', 'TOOL')
    console.instance_variable_set(:@total_rows, 100)
    console.instance_variable_set(:@page_size, 20)
    console.handle(:page_up)
    console.add(:notice, 'incoming')
    expect(console.scroll_status).to include('61–80/100', '1 new')
    console.handle(:page_down)
    expect(console.scroll_status).to eq('live')
    console.finish_request_metrics
    allow(Process).to receive(:clock_gettime).with(Process::CLOCK_MONOTONIC).and_return(100.0)
    expect(console.elapsed).to eq('4.0s')
    console.begin_request_metrics
    expect(console.operation_lines.join(' ')).to include('Completed tools 0', 'not observed')
  end

  it 'keeps tokens, cost and last tool in a short operations sidebar' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.instance_variable_set(:@width, 120)
    console.instance_variable_set(:@last_tool, 'shell')
    allow(console).to receive(:box)
    painted = []
    allow(console).to receive(:put) { |_row, _column, text, _color| painted << text }
    console.draw_sidebar(6, 94, 11)
    expect(painted.join(' ')).to include('TOKENS', 'Cost', 'LAST TOOL', 'shell')
  end

  it 'bounds giant timeline events explicitly and caches wrapping until width or events change' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.add(:result, 'evidence ' * 20_000)
    expect(console.instance_variable_get(:@timeline).first[1].bytesize).to be < 17_000
    rows = console.timeline_rows(40)
    expect(rows.map(&:last).join).to include('[display clipped at 16 KiB')
    expect(console).not_to receive(:wrap)
    expect(console.timeline_rows(40)).to equal(rows)
  end

  it 'edits graphemes and restores the full-history draft and cursor' do
    editor = PWN::Runtime::REPL::AIConsole::Editor.new
    105.times do |index|
      editor.replace("task #{index}")
      editor.submit
    end
    editor.replace("界e\u0301🙂 draft")
    editor.edit(:left)
    cursor = editor.cursor
    editor.recall(:up)
    editor.edit("\b")
    editor.recall(:down)
    expect(editor.text).to eq("界e\u0301🙂 draft")
    expect(editor.cursor).to eq(cursor)
    110.times { editor.recall(:up) }
    expect(editor.text).to eq('task 0')
    editor.replace("界e\u0301🙂")
    editor.edit(:home)
    editor.edit(:right)
    editor.edit(:delete)
    expect(editor.text).to eq('界🙂')
  end

  it 'restores IO and terminal state if rendering fails' do
    original = [$stdin, $stdout, $stderr]
    keys = []
    expect do
      launch(keys) do
        allow(@screen.stdscr).to receive(:addstr).and_raise(IOError, 'paint failed')
        nil
      end
    end.to raise_error(IOError, 'paint failed')
    expect([$stdin, $stdout, $stderr]).to eq(original)
    expect(@screen).to have_received(:close_screen)
  end

  it 'keeps cancellation and exit hints visible at the minimum supported width' do
    resized = false
    launch([]) do
      if resized
        footer = @paint.select { |line| (line.include?('^C=cancel') || line.include?('Enter=send')) && Unicode::DisplayWidth.of(line) <= 46 }
        expect(footer.join).to include('^C=cancel', '^D=back')
        expect(footer.length).to be > 1
        "\u0004"
      else
        allow(@screen).to receive_messages(lines: 14, cols: 48)
        resized = true
        nil
      end
    end
  end

  it 'renders a visible slash menu and safely handles a tiny resize' do
    keys = "/\n".chars
    stage = 0
    launch(keys) do
      if stage.zero? && @paint.any? { |row| row.include?('COMMANDS') }
        stage = 1
        allow(@screen).to receive_messages(lines: 7, cols: 35)
        "\e"
      elsif stage == 1 && @paint.any? { |row| row.include?('terminal too small') }
        stage = 2
        allow(@screen).to receive_messages(lines: 30, cols: 125)
        nil
      elsif stage == 2 && @paint.any? { |row| row.include?('OPERATIONS') }
        "\u0004"
      end
    end
    expect(@paint.join).to include('/model', 'terminal too small', 'OPERATIONS')
  end

  it 'blocks hidden composer input during tiny resize, keeps its draft and still accepts cancellation and exit' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: double(lines: 7, cols: 35), getch: nil)
    screen = double(erase: nil, refresh: nil, setpos: nil, addstr: nil)
    console.instance_variable_set(:@screen, screen)
    editor = console.instance_variable_get(:@editor)
    editor.replace('saved draft')
    console.draw
    expect(console).not_to receive(:submit)
    ['x', "\r", :paste_start, :newline, :up, "\t", :paste_end].each { |key| console.handle(key) }
    expect(editor.text).to eq('saved draft')
    expect(console).to receive(:cancel).once
    console.handle("\u0003")
    console.handle("\u0004")
    expect(console.instance_variable_get(:@leaving)).to be true
    expect(editor.text).to eq('saved draft')
  end

  it 'adds console-only commands to completion without changing the global dispatcher' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    allow(PWN::Runtime::REPL).to receive(:pwn_ai_complete).and_return(['/model'])
    console.instance_variable_get(:@editor).replace('/')
    console.complete
    expect(console.instance_variable_get(:@menu).map { |item| item[:label] }).to include('/input', '/menu', '/model')
    console.instance_variable_get(:@editor).replace('/in')
    console.complete
    expect(console.instance_variable_get(:@menu).map { |item| item[:label] }).to include('/input')
    expect(console.instance_variable_get(:@menu).map { |item| item[:label] }).not_to include('/menu')
    console.instance_variable_get(:@editor).replace('/menu')
    console.complete
    console.instance_variable_set(:@menu_index, console.instance_variable_get(:@menu).index { |item| item[:label] == '/menu' })
    console.handle("\r")
    expect(PWN::Runtime::REPL).not_to receive(:pwn_ai_dispatch_slash!)
    console.handle("\r")
    expect(console.instance_variable_get(:@menu).map { |item| item[:label] }).to include('/menu', '/input')
  end

  it 'keeps slash parameter completion live across spaces and clears stale menus on submit' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    '/verbose '.chars.each { |key| console.handle(key) }
    expect(console.instance_variable_get(:@menu).map { |item| item[:label] }).to eq(%w[off on])
    console.handle('o')
    console.handle('f')
    console.handle('f')
    console.handle("\r")
    expect(console.instance_variable_get(:@menu)).to be_nil
  end

  it 'clears every cell behind the completion popup and reverses the selected row even without colors' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    screen = double('popup screen')
    paint = []
    position = nil
    reversed = false
    allow(screen).to receive(:setpos) { |*pos| position = pos }
    allow(screen).to receive(:addstr) { |text| paint << [position, text, reversed] }
    allow(screen).to receive(:attron) do |attribute, &block|
      expect(attribute).to eq(Curses::A_REVERSE)
      reversed = true
      block.call(0) # ncurses yields the wattron result
      reversed = false
    end
    console.instance_variable_set(:@screen, screen)
    console.instance_variable_set(:@width, 80)
    console.instance_variable_set(:@height, 30)
    console.instance_variable_set(:@menu, ['/界', '/menu'])
    console.instance_variable_set(:@menu_index, 0)
    console.draw_menu
    expect(paint.take(4).map { |position_and_text| position_and_text[1] }).to eq([' ' * 65] * 4)
    selected = paint.find { |_pos, text, reverse| reverse && text.include?('/界') }
    expect(selected).not_to be_nil
    expect(console.width(selected[1])).to eq(61)
  end

  it 'keeps the terminal cursor inside the multiline composer after painting the footer' do
    launch(['界', :newline, 'é']) { "\u0004" }
    expect(@positions.last).to eq([25, 5])
  end

  it 'keeps the editing cursor in the composer while completion is open' do
    launch(['/']) { "\u0004" }
    expect(@positions.last).to eq([24, 5])
  end

  it 'keeps debug output queued and restores the debug tee after leaving curses' do
    log = PWN::Log::Log
    allow(log).to receive(:debug_dir).and_return(File.join(@tmp, 'debug'))
    previous = $stdout
    allow(PWN::AI::Agent::Loop).to receive(:call_engine).and_return(role: 'assistant', content: 'Debug final.', tool_calls: [])
    PWN::Runtime::REPL.add_commands
    keys = "/debug\nwhat color is a lemon?\n".chars
    launch(keys) { @paint.any? { |row| row.include?('Debug final.') } ? "\u0004" : nil }
    expect(log.instance_variable_get(:@debug_tee)).to equal(previous)
    expect(log.raw_stderr).not_to be_a(PWN::Runtime::REPL::AIConsole::EventIO)
    path = log.debug_log_path
    expect(File.read(path)).to include('Debug final.', 'footer iter=') if path
  ensure
    log&.stop_debug
  end

  it 'cancels the reasoning overlay with the original draft and cursor intact' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    editor = console.instance_variable_get(:@editor)
    selection = { engine: 'grok', model: 'grok-4.6', efforts: %w[low medium high], default: 'medium' }
    original = Marshal.dump(PWN::Config::Env[:ai])
    console.instance_variable_set(:@model_prompt, selection)
    console.instance_variable_set(:@model_index, 1)
    console.instance_variable_set(:@model_draft, ['/model grok grok-4.6', 7])
    expect(PWN::Runtime::REPL).not_to receive(:persist_ai_selection)
    console.handle(:down)
    expect(console.instance_variable_get(:@model_index)).to eq(2)
    console.handle("\e")
    expect(editor.text).to eq('/model grok grok-4.6')
    expect(editor.cursor).to eq(7)
    expect(Marshal.dump(PWN::Config::Env[:ai])).to eq(original)
    expect(console.instance_variable_get(:@model_prompt)).to be_nil
  end

  def rendered_header
    boundary = @rendered.find { |_row, _column, text| text.start_with?(' SESSION ') }&.first || 0
    @rendered.select { |row, _column, _text| row < boundary }.map(&:last).join
  end

  it 'repaints an asynchronous model command with all active settings before another key' do
    PWN::Config::Env[:ai][:providers] ||= {}
    PWN::Config::Env[:ai][:providers][:openai] = { model: 'old', system_role_content: 'new operator role', temp: 0.37,
                                                   max_tokens: 1234, max_prompt_length: 5678, reasoning_effort: 'fixture-effort' }
    allow(PWN::Runtime::REPL).to receive(:persist_ai_selection).and_return(false)
    keys = "/model openai header-fixture\n".chars
    launch(keys) do
      header = rendered_header
      if header.include?('header-fixture')
        expect(header).to include('openai', 'new operator role', '0.37', '1234', '5678', 'fixture-effort')
        "\u0004"
      else
        Thread.pass
        nil
      end
    end
  end

  it 'repaints settings and theme changed by a command worker without worker drawing or a wakeup key' do
    PWN::Config::Env[:ai] = { active: :ollama, providers: { ollama: { model: 'settings-fixture' } } }
    owner = Process.pid
    painted = []
    allow_any_instance_of(PWN::Runtime::REPL::AIConsole::Console).to receive(:put).and_wrap_original do |method, *args|
      painted << args
      method.call(*args)
    end
    allow(PWN::AI::Cron).to receive(:run) do
      expect(Process.pid).not_to eq(owner)
      slot = PWN::Config::Env[:ai][:providers][PWN::Config::Env[:ai][:active].to_sym]
      slot[:system_role_content] = 'worker settings role'
      slot[:temp] = 0.42
      slot[:max_tokens] = 4321
      slot[:max_prompt_length] = 8765
      slot[:reasoning_effort] = 'worker-effort'
      (PWN::Config::Env[:runtime] ||= {})[:repl] ||= {}
      PWN::Config::Env[:runtime][:repl][:aiconsole] = { theme: { category: 'magenta', header: 'blue' } }
      'offline settings fixture completed'
    end
    keys = "/cron run settings-fixture\n".chars
    launch(keys) do
      if rendered_header.include?('worker-effort')
        expect(rendered_header).to include('worker settings role', '0.42', '4321', '8765')
        expect(painted).to include([a_kind_of(Integer), a_kind_of(Integer), 'MODEL:', 7])
        value = painted.find { |_y, _x, text, color| color == 6 && text.to_s.include?('worker-effort') }
        expect(value).not_to be_nil
        expect(value[2]).not_to include('REASONING EFFORT:')
        "\u0004"
      else
        Thread.pass
        nil
      end
    end
  end

  it 'repaints accepted reasoning before another key even when persistence is session only' do
    PWN::Config::Env[:ai][:providers][:openai] = { model: 'old', reasoning_effort: 'medium' }
    allow(PWN::Runtime::REPL).to receive(:persist_ai_selection).and_return(false)
    allow(PWN::AI::Providers::OpenAI).to receive(:get_models).and_return(data: [{ id: 'gpt-6-astra', supported_reasoning_levels: [{ effort: 'medium' }, { effort: 'high' }] }])
    keys = "/model openai gpt-6-astra\n".chars
    accepted = false
    launch(keys) do
      if !accepted && @rendered.any? { |row| row.last.include?('REASONING EFFORT · SELECT') }
        accepted = true
        keys.push(:down, "\n")
        nil
      elsif accepted && rendered_header.include?('gpt-6-astra')
        expect(rendered_header).to include('REASONING EFFORT:', 'high')
        "\u0004"
      else
        Thread.pass
        nil
      end
    end
  end

  ["\e", "\u0003"].each do |cancel_key|
    it "keeps the rendered header and banner unchanged after reasoning cancellation #{cancel_key.inspect}" do
      allow(PWN::Banner).to receive(:mini_names).and_return([:falling_blocks])
      allow(PWN::Runtime::REPL).to receive(:persist_ai_selection).and_return(false)
      expect(PWN::Runtime::REPL).not_to receive(:pwn_ai_apply_model)
      allow(Time).to receive(:now).and_return(Time.now)
      # Compare model/settings/artwork, not the command's live status/timer.
      # Mission readiness and cancellation have separate regressions.
      allow_any_instance_of(PWN::Runtime::REPL::AIConsole::Console).to receive_messages(elapsed: '0.0s', state: 'fixture status')
      original = Marshal.dump(PWN::Config::Env[:ai])
      keys = "/model grok grok-4.6\n".chars
      cancelled = false
      baseline = nil
      allow(PWN::Banner).to receive(:mini_frame).and_return(['stable artwork'])
      allow(PWN::Banner).to receive(:mini_cells).and_return([[{ glyph: '█', foreground: :cyan, background: :black }]])
      launch(keys) do
        if !cancelled && @rendered.any? { |row| row.last.include?('REASONING EFFORT · SELECT') }
          baseline = rendered_header
          cancelled = true
          cancel_key
        elsif cancelled
          expect(Marshal.dump(PWN::Config::Env[:ai])).to eq(original)
          first_diff = baseline.chars.zip(rendered_header.chars).index { |left, right| left != right }
          expect(rendered_header).to eq(baseline), "header delta at #{first_diff}: #{baseline[first_diff.to_i, 180].inspect} -> #{rendered_header[first_diff.to_i, 180].inspect}"
          "\u0004"
        else
          Thread.pass
          nil
        end
      end
    end
  end

  it 'renders a resumed session and reselects artwork only for an actual session change' do
    sid = PWN::AI::Sessions.create(title: 'header resume')[:id]
    names = PWN::Banner.mini_names
    allow(PWN::Banner).to receive(:mini_names).and_return(names)
    expect(names).to receive(:sample).twice.and_return(names.first)
    keys = "/sessions resume #{sid}\n".chars
    repeated = false
    launch(keys) do
      if @pry.config.pwn_ai_session_id == sid && @rendered.any? { |row| row.last.include?('SESSION header resume') }
        if repeated
          "\u0004"
        else
          repeated = true
          keys.concat("/sessions resume #{sid}\n".chars)
          nil
        end
      end
    end
  end

  it 'prompts in curses and forwards the accepted effort to the next provider request' do
    PWN::Config::Env[:ai][:providers][:openai] = { model: 'old', reasoning_effort: 'medium' }
    allow(PWN::Runtime::REPL).to receive(:persist_ai_selection).and_return(false)
    allow(PWN::AI::Providers::OpenAI).to receive(:get_models).and_return(data: [{ id: 'gpt-6-astra', supported_reasoning_levels: [{ effort: 'low' }, { effort: 'medium' }, { effort: 'high' }] }])
    calls = File.join(@tmp, 'provider-efforts')
    allow(PWN::AI::Providers::OpenAI).to receive(:chat_with_tools) do |opts|
      File.open(calls, 'a') { |file| file.puts(opts[:reasoning_effort]) }
      { choices: [{ message: { role: 'assistant', content: 'Effort accepted.', tool_calls: [] } }] }
    end
    keys = "/model openai gpt-6-astra\n".chars
    @launch_phase = :select_effort
    launch(keys) do
      case @launch_phase
      when :select_effort
        next unless @rendered.any? { |row| row.last.include?('REASONING EFFORT · SELECT') }

        keys.push(:down, "\n")
        @launch_phase = :wait_for_model
        nil
      when :wait_for_model
        # Accepting the prompt does not mean the /model worker has finished.
        next if @console.send(:busy?)

        expect(PWN::Config::Env.dig(:ai, :providers, :openai, :reasoning_effort)).to eq('high')
        keys.concat("what color is a lemon?\n".chars)
        @launch_phase = :await_reply
        nil
      when :await_reply
        "\u0004" unless @console.send(:busy?)
      end
    end
    expect(File).to exist(calls), 'The follow-up question did not reach the provider'
    expect(File.readlines(calls, chomp: true)).to eq(['high'])
    expect(@paint.join).to include('Effort accepted.')
  end

  it 'displays the Grok effort denial once when the main reply is forbidden' do
    require 'rest-client'
    PWN::Config::Env[:ai] = { active: :grok, providers: { grok: { model: 'grok-4.7', reasoning_effort: 'high', key: 'fixture-only' } }, agent: { plan_first: false } }
    calls = File.join(@tmp, 'efforts')
    body = JSON.generate(error: { message: 'Reasoning effort high is not supported by your subscription. Private fixture detail.' })
    response = Struct.new(:code, :body, :headers).new(403, body, {})
    allow(RestClient::Request).to receive(:execute) do |call|
      File.open(calls, 'a') { |f| f.puts(JSON.parse(call.fetch(:payload)).fetch('reasoning_effort')) }
      raise RestClient::Forbidden, response
    end
    launch("Draft a thank-you note.\n".chars) { "\u0004" unless @console.busy? }
    expect(File.readlines(calls, chomp: true)).to eq(['high'])
    events = @console.instance_variable_get(:@timeline)
    expect(events.filter_map { |type, text, *| text if type == :warning }).to contain_exactly(a_string_including('HTTP 403', 'Your current Grok subscription does not include the "high" reasoning effort.'))
    expect(events.map(&:first)).not_to include(:assistant, :tool)
    expect(events.to_s).not_to include('Private fixture detail')
    expect(PWN::AI::Agent::Submission.stats).to include(by_status: { 'blocked' => 1 }, by_stage: { 'provider' => 1 })
  end

  def denied_planning_events
    require 'rest-client'
    PWN::Config::Env[:ai] = { active: :openai, providers: { openai: { model: 'fixture-model' } }, agent: { plan_first: true } }
    calls = File.join(@tmp, 'provider-calls')
    response = Struct.new(:code, :body).new(403, 'private fixture response')
    allow(PWN::AI::Providers::OpenAI).to receive(:chat_with_tools) do |opts|
      File.open(calls, 'a') { |f| f.puts(opts[:tools].nil? ? 'planning' : 'turn') }
      raise RestClient::Forbidden, response
    end
    launch("List the files in this directory\n".chars) { "\u0004" unless @console.send(:busy?) }
    expect(File.readlines(calls, chomp: true)).to eq(['planning'])
    @console.instance_variable_get(:@timeline)
  end

  it 'stops after a forbidden planning request and displays one access warning' do
    events = denied_planning_events
    expect(events.filter_map { |type, text, *| text if type == :warning }).to contain_exactly(a_string_matching(/HTTP 403.*model/i))
    expect(events.map { |_, text, *| text }.join).not_to match(/plan_first swallowed|private fixture response/)
    warning = events.find { |type, *| type == :warning }[1]
    expect(warning).to match(/planning request.*HTTP 403.*no answer/i)
    expect(events.none? { |type, *| type == :assistant }).to be(true)
    expect(PWN::AI::Sessions.load(session_id: @pry.config.pwn_ai_session_id)).to include(hash_including(role: 'notice', content: warning))
    expect(PWN::AI::Agent::Submission.stats).to include(total: 1, by_status: { 'blocked' => 1 }, by_stage: { 'planning' => 1 }, by_delivery: { 'displayed' => 1 })
  end

  [%i[open!], %i[close! delivery! abandon!]].each do |unavailable|
    it "does not stop or mask a denied turn when receipt writes (#{unavailable.join(', ')}) fail" do
      unavailable.each { |operation| allow(PWN::AI::Agent::Submission).to receive(operation).and_raise(IOError, 'private receipt error') }
      events = denied_planning_events
      expect(events.filter_map { |type, text, *| text if type == :warning }).to contain_exactly(a_string_matching(/planning request.*HTTP 403.*no answer/i))
      expect(events.to_s).not_to include('private receipt error', 'private fixture response')
    end
  end

  it 'retries a failed display acknowledgment at reap without replacing the decision or showing the error' do
    submissions = PWN::AI::Agent::Submission
    attempts = []
    allow(submissions).to receive(:delivery!).and_wrap_original do |write, **fields|
      attempts << fields
      raise IOError, 'private receipt error' if attempts.one?

      write.call(**fields)
    end
    events = denied_planning_events
    expect(events.to_s).not_to include('private receipt error')
    expect(attempts).to eq([attempts.first, attempts.first])
    expect(attempts.first).to include(delivery: :displayed)
    expect(submissions.stats).to include(total: 1, by_status: { 'blocked' => 1 }, by_delivery: { 'displayed' => 1 })
  end

  it 'identifies the source line of a request-aborting encoding error without dumping request data' do
    allow(PWN::AI::Agent::Loop).to receive(:run) { /€/.match('fixture-private-é'.b) }
    launch("Read the price.\n".chars) { "\u0004" unless @console.send(:busy?) }
    events = @console.instance_variable_get(:@timeline)
    warnings = events.filter_map { |type, text, *| text if type == :warning }
    expect(warnings).to contain_exactly(a_string_matching(/Encoding::CompatibilityError:.*ai_console_spec\.rb:\d+/m))
    expect(warnings.join).not_to include(__dir__, 'fixture-private', 'block in')
    expect(events.none? { |type, *| type == :assistant }).to be(true)
    expect(PWN::AI::Agent::Submission.stats).to include(total: 1, by_delivery: { 'displayed' => 1 })
  end

  # Net::HTTP yields binary chunks and a multibyte character can straddle two of
  # them. A tool reply assembled from such chunks is an ordinary provider
  # message: its tool calls run and the mission continues. The old contract
  # (preview the text, drop the actions, warn "action not processed") ended a
  # real engagement the moment the model wrote an ellipsis.
  def check_split_stream_tool_reply(engine, adapter, label)
    require 'rest-client'
    PWN::Config::Env[:ai] = { active: engine, engine => { model: 'fixture', base_uri: 'https://example.invalid', key: 'fixture-key' }, agent: { toolsets: nil, plan_first: false } }
    calls = File.join(@tmp, 'preview-calls')
    answer = 'The directory holds README.md and spec/.'
    msg = { role: 'assistant', content: 'Café — listing the directory…', tool_calls: [{ function: { name: 'shell', arguments: { command: 'ls' } } }] }
    wire = JSON.generate(message: msg, done: true).b
    cut = wire.index('é'.b) + 1
    allow(PWN::AI::Router).to receive(:summarize).and_return('{"title":"Lemon colour","summary":"A short answer."}')
    allow(adapter).to receive(:chat_with_tools).and_wrap_original do |chat, opts|
      if File.exist?(calls)
        File.open(calls, 'a') { |file| file.puts 'final hop' }
        { choices: [{ message: { role: 'assistant', content: answer, tool_calls: [] } }] }
      else
        chat.call(opts)
      end
    end
    allow(PWN::HTTP::TransparentBrowser).to receive(:open).and_return(browser: RestClient)
    allow(RestClient::Request).to receive(:execute) do |args|
      next '{}' if args.fetch(:url).end_with?('/show')

      File.open(calls, 'a') { |file| file.puts 'read' }
      response = double('offline stream', code: '200')
      allow(response).to receive(:read_body).and_yield(wire.byteslice(0, cut)).and_yield(wire.byteslice(cut..))
      args.fetch(:block_response).call(response)
    end
    allow(PWN::AI::Agent::Dispatch).to receive(:call).and_wrap_original do |_dispatch, opts|
      name = opts.fetch(:tool_call).dig(:function, :name)
      File.open(calls, 'a') { |file| file.puts "dispatch #{name}" }
      JSON.generate(success: true, result: { stdout: "README.md\nspec\n", stderr: '', exit: 0 })
    end
    launch("List the files in this directory\n".chars) { "\u0004" unless @console.send(:busy?) }
    events = @console.instance_variable_get(:@timeline)
    expect(File.readlines(calls, chomp: true)).to eq(['read', 'dispatch shell', 'final hop'])
    expect(events.filter_map { |type, text, *| text if type == :assistant }).to contain_exactly(answer)
    expect(events.filter_map { |type, text, *| text if type == :warning }).not_to include(a_string_matching(/#{Regexp.escape(label)}.*action.*not processed/i))
  end

  it 'runs the tool calls of a split UTF-8 Open WebUI tool reply instead of previewing it' do
    check_split_stream_tool_reply(:openwebui, PWN::AI::Providers::OpenWebUI, 'Open WebUI')
  end

  it 'runs the tool calls of a split UTF-8 Ollama tool reply instead of previewing it' do
    check_split_stream_tool_reply(:ollama, PWN::AI::Providers::Ollama, 'Ollama')
  end

  it 'does not publish a planner stream as the main reply' do
    PWN::Config::Env[:ai] = { active: :openwebui, providers: { openwebui: { model: 'fixture' } }, agent: { plan_first: true } }
    calls = File.join(@tmp, 'stream-windows')
    allow(PWN::AI::Providers::OpenWebUI).to receive(:chat_with_tools) do |opts|
      planning = Array(opts[:tools]).empty?
      File.open(calls, 'a') { |file| file.puts(planning ? 'planner' : 'main') }
      text = planning ? 'private planner café' : '未確認。'
      wire = JSON.generate(message: { role: 'assistant', content: text, thinking: 'private reasoning' }, done: true).b
      PWN::AI::Providers::OpenWebUI.send(:assemble_openwebui_stream, body: wire, rest_call: 'ollama/api/chat')
    end
    launch("List the files in this directory\n".chars) { "\u0004" unless @console.send(:busy?) }
    events = @console.instance_variable_get(:@timeline)
    expect(events.to_s).not_to match(/private planner|private reasoning/)
    expect(events.filter_map { |type, text, *| text if type == :assistant }).to eq(['未確認。'])
    expect(File.readlines(calls, chomp: true)).to eq(%w[planner main])
  end

  [[:ollama, 'Ollama', []], [:ollama, 'Ollama', nil], [:openwebui, 'Open WebUI', nil]].each do |engine, label, toolsets|
    it "delivers and saves a split UTF-8 #{label} answer with #{toolsets.nil? ? 'default tools offered' : 'tools disabled'}" do
      require 'rest-client'
      PWN::Config::Env[:ai] = { active: engine, engine => { model: 'fixture', base_uri: 'https://example.invalid', key: 'fixture-key' }, agent: { toolsets: toolsets, plan_first: false } }
      allow(PWN::AI::Router).to receive(:summarize).and_return('{"title":"Lemon colour","summary":"A short answer."}')
      allow(PWN::HTTP::TransparentBrowser).to receive(:open).and_return(browser: RestClient)
      answer = '檸檬黃。'
      allow(PWN::AI::Agent::Loop).to receive(:may_finalize?).and_call_original
      allow(PWN::Log::Log).to receive(:debug_dir).and_return(@tmp)
      message = { role: 'assistant', content: answer }
      message[:thinking] = 'private-reasoning' if toolsets.nil?
      bytes = JSON.generate(message: message, model: 'private-wire-marker', done: true).b
      split = bytes.index(answer.b) + 1
      allow(RestClient::Request).to receive(:execute) do |args|
        next '{}' if args.fetch(:url).end_with?('/show')

        payload = JSON.parse(args.fetch(:payload))
        raise 'Unexpected offered tools' unless Array(payload['tools']).any? == toolsets.nil?

        response = double('text response', code: '200')
        allow(response).to receive(:read_body).and_yield(bytes.byteslice(0, split)).and_yield(bytes.byteslice(split..))
        args.fetch(:block_response).call(response)
      end
      request = toolsets.nil? ? 'What color is a lemon? You may consult the fixture file.' : 'What color is a lemon?'
      launch("#{request}\n".chars, trace: toolsets.nil?) { "\u0004" unless @console.send(:busy?) }
      events = @console.instance_variable_get(:@timeline)
      warnings = events.filter_map { |type, text, *| text if type == :warning }
      expect(warnings).to eq([])
      expect(events.filter_map { |type, text, *| text if type == :assistant }).to contain_exactly(answer)
      expect(@paint.join).to include(answer)
      session = PWN::AI::Sessions.load(session_id: @pry.config.pwn_ai_session_id)
      expect(session.filter_map { |row| row[:content] if row[:role] == 'assistant' }).to eq([answer])
      # Trace mode shows provider thinking and debug tee rows on purpose; the
      # answer rows and the saved session never carry wire-private fields.
      shown = events.filter_map { |type, text, *| text if %i[assistant warning].include?(type) }
      expect([shown, session].to_s).not_to match(/private-reasoning|private-wire-marker/)
      if toolsets.nil?
        log = File.read(Dir.glob(File.join(@tmp, 'pwn-ai-DEBUG-*-R1.log')).fetch(0))
        expect(log).to include("final_chars=#{answer.length}")
        expect(log).not_to include('pending_action=')
      end
    end
  end

  it 'honors locally selected model and resumed session in the actual provider call' do
    sid = PWN::AI::Sessions.create(title: 'resumed console')[:id]
    PWN::AI::Sessions.append(session_id: sid, role: 'user', content: 'Previous fixture question')
    PWN::AI::Sessions.append(session_id: sid, role: 'assistant', content: 'Previous fixture answer')
    allow(PWN::Runtime::REPL).to receive(:persist_ai_selection).and_return(false)
    seen = File.join(@tmp, 'curses-provider-call.json')
    recorded = false
    allow(PWN::AI::Providers::OpenAI).to receive(:chat_with_tools) do |opts|
      unless recorded
        recorded = true
        messages = Array(opts[:messages]).map { |row| { role: row[:role] || row['role'], content: (row[:content] || row['content']).to_s } }
        File.write(seen, JSON.generate(model: PWN::Config::Env.dig(:ai, :providers, :openai, :model), call_model: opts[:model], messages: messages))
      end
      { choices: [{ message: { role: 'assistant', content: 'Selected route.', tool_calls: [] } }] }
    end
    allow(PWN::AI::Router).to receive(:summarize).and_return('{"title":"Resumed console","summary":"Fixture summary."}')
    keys = "/model openai console-fixture\n".chars
    phase = :model
    launch(keys) do
      @launch_phase = phase
      idle = @console && !@console.send(:busy?)
      prompt = @console&.instance_variable_get(:@model_prompt)
      case phase
      when :model
        if idle && !prompt && @paint.join.include?('model=console-fixture') && PWN::Config::Env.dig(:ai, :providers, :openai, :model) == 'console-fixture'
          phase = :resume
          keys.concat("/sessions resume resumed console\n".chars)
        end
        nil
      when :resume
        if idle && !prompt && @pry.config.pwn_ai_session_id == sid && PWN::Config::Env.dig(:ai, :providers, :openai, :model) == 'console-fixture'
          phase = :ask
          keys.concat("what color is a lemon?\n".chars)
        end
        nil
      else
        "\u0004" if idle
      end
    end
    expect(@pry.config.pwn_ai_session_id).to eq(sid)
    expect(File).to exist(seen), "Mission finished without calling the provider: #{@console.instance_variable_get(:@timeline).inspect}"
    observed = JSON.parse(File.read(seen), symbolize_names: true)
    expect(observed[:model]).to eq('console-fixture')
    expect(observed[:call_model]).to eq('console-fixture')
    expect(observed[:messages]).to include(
      hash_including(role: 'user', content: 'Previous fixture question'),
      hash_including(role: 'assistant', content: 'Previous fixture answer'),
      hash_including(role: 'user', content: 'what color is a lemon?')
    )
    expect(@paint.join).to include('Selected route.')
    expect(PWN::AI::Sessions.load(session_id: sid).map { |row| row[:content] }.join).to include('Selected route.')
  end

  it 'strips spinner controls, redacts queued secrets, and accepts binary dependency warnings' do
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.add(:notice, "\e[?25h\e[0m")
    expect(console.instance_variable_get(:@timeline)).to be_empty
    console.add(:warning, "api_key=super-secret-fixture\n\e[31mwarning\e[0m")
    expect(console.instance_variable_get(:@timeline).inspect).not_to include('super-secret-fixture', "\e")
    expect { console.add(:warning, "warning\xff".b) }.not_to raise_error
  end

  it 'decodes terminal keys and Unicode without a competing stdin reader' do
    require 'pty'
    master, slave = PTY.open
    slave.raw do
      reader = PWN::Runtime::REPL::AIConsole::Keyboard.new(slave)
      master.write("界\e[D\e[13;2u\e[3~\e[5~")
      expect(Array.new(5) { reader.call }).to eq(['界', :left, :newline, :delete, :page_up])
    end
  ensure
    master&.close
    slave&.close
  end

  it 'consumes valid UTF-8 prefixes immediately and recovers from malformed bytes' do
    source = double('incremental terminal', wait_readable: false)
    reader = PWN::Runtime::REPL::AIConsole::Keyboard.new(source)
    buffer = reader.instance_variable_get(:@buffer)
    buffer << "a\xe7".b
    expect(reader.call).to eq('a')
    expect(reader.call).to be_nil
    buffer << "\x95\x8c".b
    expect(reader.call).to eq('界')
    buffer << "\xff\xe0\x80b\xe7c".b
    expect(Array.new(6) { reader.call }).to eq(['�', '�', '�', 'b', '�', 'c'])
    buffer << "\xf0\x9f".b
    expect(reader.call).to be_nil
    buffer << "\x99\x82".b
    expect(reader.call).to eq('🙂')
  end

  it 'keeps the grapheme cursor valid when combining characters arrive as separate terminal keys' do
    editor = PWN::Runtime::REPL::AIConsole::Editor.new
    editor.insert('e')
    editor.insert("\u0301")
    expect(editor.cursor).to eq(1)
    editor.edit("\b")
    expect(editor.text).to eq('')
  end

  it 'exposes steering and cancellation as operational states rather than simulated progress' do
    control = PWN::Runtime::REPL::AIConsole::Control.new(input: StringIO.new, output: StringIO.new)
    control.submit('revised task')
    expect(control.phase.to_s).to include('steering')
    console = PWN::Runtime::REPL::AIConsole::Console.new(pry: Pry.new, input: StringIO.new, curses: nil, getch: nil)
    console.instance_variable_set(:@worker, Thread.current)
    console.instance_variable_set(:@cancelling, true)
    expect(console.state).to include('cancelling')
  end

  it 'keeps network slash commands off the event thread so tool prompts can receive explicit input' do
    entered = PWNTestPipeQueue.new
    expect(PWN::AI::Agent::Loop).not_to receive(:run)
    allow(PWN::Runtime::REPL).to receive(:pwn_ai_dispatch_slash!).with(request: '/mcp call fixture', pry: anything, raise_errors: true) do
      entered << true
      puts "local command received: #{$stdin.gets}"
      true
    end
    keys = "/mcp call fixture\n".chars
    sent = false
    launch(keys) do
      if !sent && !entered.empty?
        sent = true
        keys.concat("/input ready\n".chars)
        nil
      elsif @paint.any? { |row| row.include?('local command received: ready') }
        "\u0004"
      end
    end
  end

  it 'routes the actual pwn-ai command into the default fullscreen console and leaves the mode on return' do
    repl = PWN::Runtime::REPL
    repl.add_commands
    pi = Pry.new
    pi.config.pwn_ai_startup_session_id = 'prepared-console-session'
    allow(PWN::AI::Sessions).to receive(:activate).with(session_id: 'prepared-console-session').and_return(nil)
    allow(PWN::AI::ModuleSkills).to receive(:install)
    allow(PWN::Config::Mgmt).to receive(:load_skills)
    allow(PWN::Config::Mgmt).to receive(:load_memory)
    allow(PWN::AI::Memory).to receive(:load).and_return({})
    allow(PWN::AI::Cron).to receive(:list).and_return({})
    expect(PWN::Runtime::REPL::AIConsole).to receive(:run).with(pry: pi).and_return(:closed)
    expect(repl).to receive(:leave_special_mode!).with(pry: pi)
    Pry::Commands.find_command('pwn-ai').new(pry_instance: pi, output: StringIO.new).process
    expect(pi.config.pwn_ai_session_id).to eq('prepared-console-session')
  end

  it 'provides a public curses console with an honest non-terminal fallback' do
    expect(PWN::Runtime::REPL.const_defined?(:AIConsole)).to be true
    expect(PWN::Runtime::REPL::AIConsole.run(pry: Pry.new, input: StringIO.new, output: StringIO.new)).to eq(:unavailable)
  end
end
