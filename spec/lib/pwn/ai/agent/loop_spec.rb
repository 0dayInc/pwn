# frozen_string_literal: true

require 'spec_helper'
require 'tmpdir'
require 'fileutils'

describe PWN::AI::Agent::Loop do # rubocop:disable Metrics/BlockLength
  around do |example|
    Dir.mktmpdir('loop-controller-') do |control|
      @runtime_control = control
      example.run
    end
  end

  before do
    FileUtils.mkdir_p(File.join(@runtime_control, 'sessions'))
    allow(PWN::AI::Sessions).to receive(:sessions_dir).and_return(File.join(@runtime_control, 'sessions'))
  end

  describe 'runtime execution boundaries' do
    include_context 'pwn tmp sandbox'

    before do
      allow(Dir).to receive(:home).and_return(@tmp)
      @work = File.join(@tmp, 'work')
      FileUtils.mkdir_p(@work)
      stub_const('PWN::AI::Agent::OpenGoal::GOAL_FILE', File.join(@tmp, 'open_goal.json'))
      allow(PWN::AI::Agent::TaskSummarizer).to receive(:enabled?).and_return(false)
      allow(described_class).to receive(:should_auto_introspect?).and_return(false)
      @agent_cfg[:plan_first] = false
    end

    it 'finishes the offline PDF flow after cumulative combined and separate host observations', :requires_landlock do
      FileUtils.mkdir_p(File.join(@tmp, 'output'))
      pdf = File.join(@tmp, 'output', 'pentest-report.pdf')
      note = File.join(@tmp, 'output', 'notes.txt')
      request = "Generate a report, i.e. a PDF; save #{pdf} and #{note}"
      runtime = PWN::AI::Agent::RequestRuntime.new(request: request, session_id: 'pdf-replay', engine: :openai, artifact_root: @runtime_control, trace: false)
      code = "PWN::Reports::Format::PDF.generate(path: #{pdf.inspect}, title: 'Offline pentest fixture', findings: []); File.read(#{pdf.inspect}, 8)"
      turns = [
        { role: 'assistant', tool_calls: [{ id: 'pdf-write', type: 'function', function: { name: 'pwn_eval', arguments: { code: code }.to_json } }] },
        { role: 'assistant', tool_calls: [{ id: 'note-write', type: 'function', function: { name: 'shell', arguments: { command: "printf verified > #{note}", timeout: 10 }.to_json } }] },
        { role: 'assistant', tool_calls: [{ id: 'readback', type: 'function', function: { name: 'shell', arguments: { command: "stat #{pdf}; sha256sum #{pdf}; cat #{note}", timeout: 10 }.to_json } }] },
        { role: 'assistant', content: 'The PDF and notes are written and verified.' }
      ]
      hops = 0
      allow(PWN::AI::Providers::OpenAI).to receive(:chat_with_tools) do
        hops += 1
        raise 'unexpected completion bounce' if turns.empty?

        { choices: [{ message: turns.shift }] }
      end
      tool_results = []
      result = described_class.run(request: request, session_id: 'pdf-replay', runtime: runtime, system_role_content: 'offline fixture', on_tool: ->(*row) { tool_results << row })
      expect(result).to eq('The PDF and notes are written and verified.'), tool_results.inspect
      expect(hops).to eq(4)
      expect(runtime.contract[:required_artifacts]).to contain_exactly(pdf, note)
      expect(runtime.outcome[:status]).to eq('complete')
      expect(runtime.observations.keys).to contain_exactly(pdf, note)
      expect(File.binread(pdf)).to start_with('%PDF-1.4')
      expect(File.binread(pdf)).to include('%%EOF')
      expect(runtime.observations[pdf][:sha256]).to eq(Digest::SHA256.file(pdf).hexdigest)
    end

    it 'returns a precise blocked outcome instead of bouncing uncertain effects forever' do
      runtime = PWN::AI::Agent::RequestRuntime.new(request: 'Perform the fixture mutation', session_id: 'uncertain-replay', engine: :openai, artifact_root: @runtime_control, trace: false)
      expect do
        runtime.execute_tool(name: 'fixture_write', args: { target: 'exact-target' }, effect: :write, action_id: 'uncertain-call') { raise Timeout::Error }
      end.to raise_error(Timeout::Error)
      expect(PWN::AI::Providers::OpenAI).to receive(:chat_with_tools).once do |opts|
        expect([*opts[:tools], *opts[:server_tools], opts[:tool_choice]].compact).to be_empty
        { choices: [{ message: { role: 'assistant', content: 'Done.' } }] }
      end
      expect(PWN::AI::Agent::Dispatch).not_to receive(:call)
      result = described_class.run(request: runtime.request, session_id: runtime.session_id, runtime: runtime, system_role_content: 'offline fixture')
      expect(result).to include('blocked:', 'uncertain-call', 'operator-approved reconciliation')
      expect(runtime.outcome[:status]).to eq('blocked')
      expect(runtime.unmet).to eq(['uncertain_side_effect'])
    end

    it 'returns only display text and an unprocessed-action notice to a caller without a console' do
      request = 'What is the fixture answer?'
      runtime = PWN::AI::Agent::RequestRuntime.new(request: request, session_id: 'direct-preview', engine: :ollama, artifact_root: @runtime_control, trace: false)
      message = { role: 'assistant', content: "\u00a0\u3000", thinking: 'Résumé of private fixture reasoning', tool_calls: [{ function: { name: 'fixture', arguments: { value: 'not-for-display' } } }] }
      wire = JSON.generate(message: message, done: true).b
      expect(PWN::AI::Providers::Ollama).to receive(:chat_with_tools).once do |opts|
        expect([*opts[:tools], *opts[:server_tools]]).to be_empty
        PWN::AI::Providers::Ollama.send(:assemble_ollama_stream, body: wire, rest_call: 'api/chat')
      end
      expect(PWN::AI::Agent::Dispatch).not_to receive(:call)
      result = described_class.run(request: request, runtime: runtime, session_id: runtime.session_id, system_role_content: 'fixture')
      expect(result).to eq("The provider returned no user-facing text.\n\nOllama: A requested action was not processed.")
      expect(runtime.outcome[:status]).to eq('incomplete')
      expect(runtime.events.none? { |event| event[:action_id] }).to be(true)
    end

    it 'stops a sequence of empty provider finals without retrying the same blank answer forever' do
      outcome = nil
      attempts = 0
      allow(PWN::AI::Providers::Ollama).to receive(:chat_with_tools) do
        attempts += 1
        raise 'third identical empty response requested' if attempts > 2

        { choices: [{ message: { role: 'assistant', content: attempts == 1 ? ' ' : "\u00a0\u3000" } }] }
      end
      result = described_class.run(request: 'What color is grass?', session_id: 'empty-replies', engine: :ollama,
                                   system_role_content: 'fixture', on_outcome: ->(row) { outcome = row })
      expect(attempts).to eq(2)
      expect(result).to include('two consecutive empty replies')
      expect(outcome[:status]).to eq('incomplete')
    end

    it 'does not present an unverified display-only answer as a verified result' do
      request = 'What is the fixture answer?'
      sid = PWN::AI::Sessions.create(title: 'verification not run')[:id]
      contract = { root: @tmp, requirements: [request], checks: [{ requirement: request, kind: :file, path: 'missing' }] }
      expect(PWN::AI::Providers::Ollama).to receive(:chat_with_tools).once do |opts|
        expect([*opts[:tools], *opts[:server_tools]]).to be_empty
        wire = JSON.generate(message: { role: 'assistant', content: 'Vérifié.' }, done: true).b
        PWN::AI::Providers::Ollama.send(:assemble_ollama_stream, body: wire, rest_call: 'api/chat')
      end
      outcome = nil
      result = described_class.run(request: request, session_id: sid, engine: :ollama, system_role_content: 'fixture', verification_contract: contract, on_outcome: ->(row) { outcome = row })
      expect(result).to include('Vérifié.', 'Verification was not run.')
      expect(outcome[:status]).to eq('incomplete')
      expect(PWN::AI::Sessions.load(session_id: sid)).to include(hash_including(role: 'notice', content: result))
      expect(PWN::AI::Sessions.to_llm_messages(session_id: sid)).not_to include(hash_including(role: 'assistant', content: 'Vérifié.'))
    end

    it 'keeps an older unfinished goal in the same session when a factual display reply completes' do
      sid = PWN::AI::Sessions.create(title: 'separate goal')[:id]
      original = described_class.send(:request_runtime, session_id: sid, request: 'Write a fixture note.', artifact_root: @runtime_control)
      previous = Thread.current[:pwn_request_runtime]
      begin
        Thread.current[:pwn_request_runtime] = original
        original.start!
        PWN::AI::Agent::OpenGoal.begin!(request: original.request, session_id: sid)
      ensure
        Thread.current[:pwn_request_runtime] = previous
      end
      expect(PWN::AI::Providers::Ollama).to receive(:chat_with_tools).once do |opts|
        expect([*opts[:tools], *opts[:server_tools]]).to be_empty
        wire = JSON.generate(message: { role: 'assistant', content: 'Jaune — yellow.' }, done: true).b
        PWN::AI::Providers::Ollama.send(:assemble_ollama_stream, body: wire, rest_call: 'api/chat')
      end
      notices = []
      expect(described_class.run(request: 'What color is a lemon?', session_id: sid, engine: :ollama, system_role_content: 'fixture', on_notice: ->(msg) { notices << msg })).to eq('Jaune — yellow.')
      expect(notices).to eq(['Ollama: No actions from this reply were processed.'])
      resumed = described_class.send(:request_runtime, session_id: sid, request: 'continue')
      expect([resumed.request_id, resumed.request]).to eq([original.request_id, original.request])
    end

    it 'preserves the reconciliation block after two empty replies' do
      runtime = PWN::AI::Agent::RequestRuntime.new(request: 'Check the fixture.', session_id: 'empty-block', engine: :openai, artifact_root: @runtime_control)
      expect do
        runtime.execute_tool(name: 'fixture_write', args: { target: 'fixture' }, effect: :write, action_id: 'fixture-id') { raise Timeout::Error }
      end.to raise_error(Timeout::Error)
      expect(PWN::AI::Providers::OpenAI).to receive(:chat_with_tools).at_most(:twice).and_return(choices: [{ message: { role: 'assistant', content: '' } }])
      result = described_class.run(request: runtime.request, runtime: runtime, session_id: runtime.session_id, system_role_content: 'fixture')
      expect(result).to include('operator-approved reconciliation', 'fixture-id')
      expect(runtime.outcome[:status]).to eq('blocked')
    end

    it 'verifies an exact HTTP target at the actual Loop finalization boundary' do
      require 'socket'
      server = TCPServer.new('127.0.0.1', 0)
      url = "http://127.0.0.1:#{server.addr[1]}/ready"
      request = "Check #{url}"
      responder = Thread.new do
        client = server.accept
        while (line = client.gets)
          break if line == "\r\n"
        end
        client.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        client.close
      end
      sid = PWN::AI::Sessions.create(title: 'http verifier fixture')[:id]
      runtime = PWN::AI::Agent::RequestRuntime.new(request: request, session_id: sid, engine: :openai, artifact_root: @runtime_control, trace: false)
      allow(PWN::AI::Providers::OpenAI).to receive(:chat_with_tools).and_return(choices: [{ message: { role: 'assistant', content: 'Checked.' } }])
      contract = { root: @tmp, requirements: [request], allowed_urls: [url], checks: [{ requirement: request, kind: :http, url: url, expected: 'ok' }] }
      result = described_class.run(request: request, session_id: sid, runtime: runtime, verification_contract: contract, enabled_toolsets: [], system_role_content: 'fixture')
      expect(result).to eq('Checked.')
      expect(runtime.outcome[:status]).to eq('complete')
      expect(runtime.evidence.first).to include(kind: 'http', locator: url, source_id: 'original', passed: true)
      expect(runtime.host_evidenced?('127.0.0.1')).to be true
      expect(runtime.host_evidenced?('127.0.0.10')).to be false
    ensure
      server&.close
      responder&.kill
      responder&.join
    end

    it 'owns provider retries at the real transport boundary without Loop amplification' do
      require 'rest-client'
      attempts = 0
      allow(PWN::HTTP::TransparentBrowser).to receive(:open).and_return(browser: RestClient)
      allow(PWN::AI::HttpRetry).to receive(:report_event)
      allow(RestClient::Request).to receive(:execute) do
        attempts += 1
        raise RestClient::Exceptions::ReadTimeout, 'Timed out reading'
      end
      outcome = nil
      result = described_class.run(request: 'Return a fixture answer.', session_id: 'retry-owner', system_role_content: 'fixture',
                                   provider_attempts: 3, provider_config: { active: :openai, providers: { openai: { model: 'gpt-4', key: 'fixture-key' } } },
                                   on_outcome: ->(row) { outcome = row })
      expect(attempts).to eq(3)
      expect(result).to include('engine hop failed')
      expect(outcome[:status]).to eq('incomplete')
      expect(Thread.current[:pwn_provider_attempt_owner]).to be_nil
    end

    %i[anthropic grok gemini ollama openwebui].each do |provider|
      it "owns #{provider} retries through the actual adapter without transport amplification" do
        require 'rest-client'
        attempts = 0
        requests = []
        allow(PWN::HTTP::TransparentBrowser).to receive(:open).and_return(browser: RestClient)
        allow(PWN::AI::HttpRetry).to receive(:report_event)
        allow(RestClient::Request).to receive(:execute) do |wire|
          requests << wire[:url]
          next '{}' if wire[:url].end_with?('/api/show')

          attempts += 1
          raise RestClient::Exceptions::ReadTimeout, 'Timed out reading'
        end
        outcome = nil
        described_class.run(request: 'Return a fixture answer.', session_id: "retry-#{provider}", system_role_content: 'fixture',
                            provider_attempts: 3, provider_config: { active: provider, provider => { model: 'fixture', key: 'fixture-key', base_uri: 'https://fixture.invalid' } },
                            on_outcome: ->(row) { outcome = row })
        expect(attempts).to eq(3), requests.inspect
        expect(outcome[:status]).to eq('incomplete')
      end
    end

    it 'cancels an in-flight provider and joins its request-owned worker' do
      started = Queue.new
      cancelled = false
      provider_thread = nil
      allow(PWN::AI::Providers::OpenAI).to receive(:chat_with_tools) do
        provider_thread = Thread.current
        started << true
        sleep
      end
      outcome = nil
      canceller = Thread.new do
        started.pop
        cancelled = true
      end
      expect do
        described_class.run(request: 'Return a fixture answer.', session_id: 'cancel-owner', engine: :openai, system_role_content: 'fixture',
                            cancel: -> { cancelled }, on_outcome: ->(row) { outcome = row })
      end.to raise_error(Interrupt)
      expect(outcome[:status]).to eq('cancelled')
      expect(provider_thread).not_to be_alive
    ensure
      canceller&.kill
      canceller&.join
    end

    it 'cancels a real mutation in Loop and denies its replay after checkpoint restore', :requires_landlock do
      counter = File.join(@work, 'cancel-counter.txt')
      cancelled = false
      options = { request: "Run the fixture mutation and write #{counter}", session_id: 'tool-cancel', request_id: 'same', engine: :openai,
                  artifact_root: @runtime_control, trace: false, cancel: -> { cancelled } }
      runtime = PWN::AI::Agent::RequestRuntime.new(options)
      args = { command: "printf 'once\\n' >> #{counter}; sleep 30", timeout: 180 }
      reply = { role: 'assistant', tool_calls: [{ id: 'mutation', type: 'function', function: { name: 'shell', arguments: args.to_json } }] }
      allow(PWN::AI::Providers::OpenAI).to receive(:chat_with_tools).and_return(choices: [{ message: reply }])
      canceller = Thread.new do
        # Wait for the actual mutation, including cold kernel-policy inventory.
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 60
        sleep 0.01 until File.exist?(counter) || Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
        cancelled = true
      end
      expect { described_class.run(request: runtime.request, session_id: 'tool-cancel', runtime: runtime, system_role_content: 'fixture') }.to raise_error(Interrupt)
      expect(runtime.outcome[:status]).to eq('cancelled')
      restored = PWN::AI::Agent::RequestRuntime.new(options.except(:cancel).merge(resume: true))
      restored.start!
      denied = restored.execute_tool(name: 'shell', args: args, effect: :write) { raise 'must not replay' }
      expect(denied[:error]).to eq('uncertain_side_effect')
      expect(File.readlines(counter)).to eq(["once\n"])
    ensure
      canceller&.kill
      canceller&.join
    end

    it 'keeps simultaneous Loop provider configuration and model routes isolated' do
      seen = Queue.new
      ready = Queue.new
      allow(PWN::AI::Providers::OpenAI).to receive(:chat_with_tools) do |options|
        config = PWN::AI::HttpRetry.provider_config(engine: :openai)
        ready << true
        sleep 0.03
        seen << [options[:model], config[:base_uri], options[:reasoning_effort]]
        { choices: [{ message: { role: 'assistant', content: 'Fixture answer.' } }] }
      end
      workers = %w[first second].map do |name|
        Thread.new do
          described_class.run(request: 'Return a fixture answer.', session_id: name, system_role_content: 'fixture', enabled_toolsets: [],
                              provider_config: { active: :openai, providers: { openai: { model: name, base_uri: "https://#{name}.invalid", reasoning_effort: name } } })
        end
      end
      workers.each(&:value)
      expect(ready.size).to eq(2)
      expect(2.times.map { seen.pop }).to contain_exactly(['first', 'https://first.invalid', 'first'], ['second', 'https://second.invalid', 'second'])
    ensure
      workers&.each { |worker| worker.kill if worker.alive? }
      workers&.each(&:join)
    end

    it 'overlaps independent reads while preserving real write barriers and start/end order', :requires_landlock do
      left = File.join(@work, 'left.txt')
      right = File.join(@work, 'right.txt')
      output = File.join(@work, 'out.txt')
      File.write(left, 'left')
      File.write(right, 'right')
      timing_path = File.join(@work, 'timings.jsonl')
      allow(PWN::Runtime::ArtifactRegistry).to receive(:read_page).and_wrap_original do |original, options|
        start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        rendezvous = "#{timing_path}.#{File.exist?(output) ? 'after' : 'before'}"
        File.open(rendezvous, 'a') do |file|
          file.flock(File::LOCK_EX)
          file.puts('started')
        end
        deadline = start + 10
        until File.readlines(rendezvous).length == 2
          raise 'parallel reads did not rendezvous' if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

          sleep 0.005
        end
        value = original.call(options)
        File.open(timing_path, 'a') do |file|
          file.flock(File::LOCK_EX)
          file.puts(JSON.generate([start, Process.clock_gettime(Process::CLOCK_MONOTONIC)]))
        end
        value
      end
      calls = [left, right].each_with_index.map { |path, index| { id: "read#{index}", type: 'function', function: { name: 'artifact_read', arguments: { path: path }.to_json } } }
      calls << { id: 'barrier', type: 'function', function: { name: 'shell', arguments: { command: "printf verified > #{output}" }.to_json } }
      calls << { id: 'barrier-last', type: 'function', function: { name: 'shell', arguments: { command: "printf '!' >> #{output}" }.to_json } }
      calls.concat([left, right].each_with_index.map { |path, index| { id: "after#{index}", type: 'function', function: { name: 'artifact_read', arguments: { path: path }.to_json } } })
      replies = [{ role: 'assistant', tool_calls: calls }, { role: 'assistant', content: 'Verified.' }]
      allow(PWN::AI::Providers::OpenAI).to receive(:chat_with_tools) { { choices: [{ message: replies.shift || raise('unexpected provider call') }] } }
      runtime = PWN::AI::Agent::RequestRuntime.new(request: "Write #{output}", session_id: 'parallel', engine: :openai, trace: false, artifact_root: @runtime_control)
      expect(described_class.run(request: runtime.request, runtime: runtime, session_id: 'parallel', system_role_content: 'fixture')).to eq('Verified.')
      timings = File.readlines(timing_path).map { |line| JSON.parse(line) }
      expect(timings.length).to eq(4)
      expect(timings[0][0]).to be < timings[1][1]
      expect(timings[1][0]).to be < timings[0][1]
      events = runtime.events.select { |row| %w[start end].include?(row[:phase]) }
      barrier_start = events.index { |row| row[:action_id] == 'barrier' && row[:phase] == 'start' }
      barrier_end = events.index { |row| row[:action_id] == 'barrier-last' && row[:phase] == 'end' }
      first_write_end = events.index { |row| row[:action_id] == 'barrier' && row[:phase] == 'end' }
      last_write_start = events.index { |row| row[:action_id] == 'barrier-last' && row[:phase] == 'start' }
      expect(first_write_end).to be < last_write_start
      expect(events[0...barrier_start].count { |row| row[:phase] == 'end' }).to eq(2)
      expect(events[(barrier_end + 1)..].count { |row| row[:phase] == 'start' }).to eq(2)
      expect(File.read(output)).to eq('verified!')
    end
  end

  describe 'evidence-owned completion' do
    include_context 'pwn tmp sandbox'

    before do
      allow(Dir).to receive(:home).and_return(@tmp)
      @work = File.join(@tmp, 'work')
      FileUtils.mkdir_p(@work)
      stub_const('PWN::AI::Agent::OpenGoal::GOAL_FILE', File.join(@tmp, 'open_goal.json'))
      allow(PWN::AI::Agent::TaskSummarizer).to receive(:enabled?).and_return(false)
      allow(described_class).to receive(:should_auto_introspect?).and_return(false)
      @agent_cfg[:plan_first] = false
    end

    it 'accepts Verification complete after an actual write without wording-dependent retries', :requires_landlock do
      path = File.join(@work, 'answer.txt')
      replies = [
        { role: 'assistant', tool_calls: [{ id: 'write', type: 'function', function: { name: 'shell', arguments: { command: "printf verified > #{path}" }.to_json } }] },
        { role: 'assistant', content: 'Verification complete.' }
      ]
      allow(described_class).to receive(:call_engine) do
        raise 'unexpected provider retry' if replies.empty?

        expect(Thread.current[:pwn_request_runtime]).to be_a(PWN::AI::Agent::RequestRuntime)
        replies.shift
      end
      result = described_class.run(request: "Write #{path}", session_id: 'completion', system_role_content: 'fixture', engine: :openai)
      expect(result).to eq('Verification complete.')
      expect(File.read(path)).to eq('verified')
    end

    it 'does not bypass an answer contract through a cheap greeting return' do
      sid = PWN::AI::Sessions.create(title: 'answer contract')[:id]
      allow(described_class).to receive(:call_engine).and_return(role: 'assistant', content: 'Wrong answer.')
      outcome = nil
      result = described_class.run(request: 'hello', session_id: sid, enabled_toolsets: [], system_role_content: 'fixture',
                                   on_outcome: ->(row) { outcome = row },
                                   verification_contract: { root: @tmp, requirements: ['hello'], checks: [{ requirement: 'hello', kind: :answer, expected: 'Hello.' }] })
      expect(result).to include('incomplete')
      expect(outcome[:status]).to eq('incomplete')
    end

    it 'automatically restores the session checkpoint identity for continue' do
      runtime = PWN::AI::Agent::RequestRuntime.new(request: "Write #{@tmp}/resume.txt", session_id: 'resume', request_id: 'original', artifact_root: @runtime_control, trace: false)
      Thread.current[:pwn_request_runtime] = runtime
      PWN::AI::Agent::OpenGoal.begin!(request: runtime.request, session_id: 'resume')
      runtime.finish!(status: 'incomplete')
      Thread.current[:pwn_request_runtime] = nil
      expect(described_class).to receive(:run_turn) do |opts|
        restored = Thread.current[:pwn_request_runtime]
        expect(restored.request_id).to eq('original')
        expect(restored.original_request).to eq(runtime.original_request)
        expect(opts[:request]).to eq(runtime.request)
        'still incomplete'
      end
      expect(described_class.run(request: 'continue', session_id: 'resume')).to eq('still incomplete')
    ensure
      Thread.current[:pwn_request_runtime] = nil
    end

    it 'drives the actual runtime/provider adapter boundary and harmless Dispatch write', :requires_landlock do
      PWN::Config::Env[:ai][:active] = :openai
      path = File.join(@work, 'provider.txt')
      replies = [
        { role: 'assistant', tool_calls: [{ id: 'write', type: 'function', function: { name: 'shell', arguments: { command: "printf provider > #{path}" }.to_json } }] },
        { role: 'assistant', content: 'Verification complete.' }
      ]
      expect(PWN::AI::Providers::OpenAI).to receive(:chat_with_tools).twice do |opts|
        expect(opts[:messages]).to be_an(Array)
        { choices: [{ message: replies.shift }] }
      end
      result = described_class.run(request: "Write #{path}", session_id: 'provider', system_role_content: 'fixture')
      expect(result).to eq('Verification complete.')
      expect(File.read(path)).to eq('provider')
    end

    it 'retains completion evidence after all tool messages are evicted', :requires_landlock do
      path = File.join(@work, 'compacted.txt')
      runtime = PWN::AI::Agent::RequestRuntime.new(request: "Write #{path}", session_id: 'compact', artifact_root: @runtime_control, trace: false)
      replies = [
        { role: 'assistant', tool_calls: [{ id: 'write', type: 'function', function: { name: 'shell', arguments: { command: "printf compacted > #{path}" }.to_json } }] },
        { role: 'assistant', content: 'Verification complete.' }
      ]
      allow(described_class).to receive(:call_engine) do |opts|
        raise 'unexpected provider retry' if replies.empty?

        opts[:messages].reject! { |row| row[:role] == 'tool' || row[:tool_calls] }
        replies.shift
      end
      on_tool = lambda do |name, _args, _result|
        next unless name == 'shell'

        checkpoint = JSON.parse(File.read(runtime.checkpoint_path))
        expect(checkpoint.dig('observations', path, 'sha256')).to eq(Digest::SHA256.file(path).hexdigest)
        expect(checkpoint.dig('observations', path, 'action_id')).to eq('write')
        expect(checkpoint.dig('observations', path, 'tool')).to eq('shell')
      end
      expect(described_class.run(request: runtime.request, runtime: runtime, session_id: 'compact', system_role_content: 'fixture', engine: :openai, on_tool: on_tool)).to eq('Verification complete.')
      expect(runtime.outcome[:status]).to eq('complete')
      persisted = JSON.parse(File.read(runtime.checkpoint_path))
      expect(persisted.dig('observations', path, 'sha256')).to eq(Digest::SHA256.file(path).hexdigest)
      expect(Thread.current[:pwn_request_runtime]).to be_nil
    end

    it 'does not let unrelated read effects prove a write' do
      expect(described_class.send(:write_verified?, request: 'Update the remote record', effects: %i[write read], messages: [])).to be(false)
    end

    it 'does not treat lack of available tools as proof that requested host work completed' do
      Thread.current[:pwn_loop_no_tools] = true
      expect(described_class.send(:request_unsatisfied?, request: 'write a report', messages: [])).to be(true)
    ensure
      Thread.current[:pwn_loop_no_tools] = nil
    end

    it 'returns a structured blocked outcome when explicit tool exposure cannot perform host work' do
      calls = 0
      outcome = nil
      allow(described_class).to receive(:call_engine) do
        calls += 1
        raise 'unexpected provider retry' if calls > 1

        { role: 'assistant', content: 'Done.' }
      end
      result = described_class.run(request: 'write a report', session_id: 'no-tools', enabled_toolsets: [],
                                   system_role_content: 'fixture', on_outcome: ->(row) { outcome = row })
      expect(result).to include('blocked')
      expect(outcome[:status]).to eq('blocked')
    end

    it 'keeps verification errors unmet rather than converting them to an empty list' do
      allow(PWN::AI::Agent::TurnFinalizer).to receive(:arbitrate).and_raise(IOError, 'checker unavailable')
      unmet = described_class.send(:completion_unmet, request: 'Write /tmp/fixture.txt', messages: [])
      expect(unmet).to include(a_string_starting_with('verification_error:'))
      expect(described_class.send(:request_unsatisfied?, request: 'Write /tmp/fixture.txt', messages: [])).to be(true)
    end

    it 'searches binary tool output and files without an encoding verification error' do
      path = File.join(@tmp, 'binary-evidence.bin')
      File.binwrite(path, "prefix \xff\xfe suffix\n".b)
      Thread.current[:pwn_loop_deliverables] = {
        paths: [], min_seconds: 0, skills: [], proofs: [], hosts: [],
        techniques: ['T1059'], issue_work: false
      }
      messages = [
        { role: 'assistant', content: "notes include T1059 and #{path}" },
        { role: 'tool', content: "payload \xff".b }
      ]
      unmet = described_class.send(:completion_unmet, request: 'check T1059', messages: messages)
      expect(unmet.grep(/\Averification_error:/)).to eq([])
      expect(unmet).not_to include('techniques')
    ensure
      Thread.current[:pwn_loop_deliverables] = nil
    end

    it 'terminates checker errors with a durable verification_error outcome, not a success' do
      request = "Write #{File.join(@tmp, 'error.txt')}"
      runtime = PWN::AI::Agent::RequestRuntime.new(request: request, session_id: 'error', artifact_root: @runtime_control, trace: false)
      allow(PWN::AI::Agent::TurnFinalizer).to receive(:arbitrate).and_raise(IOError, 'checker unavailable')
      allow(described_class).to receive(:call_engine).and_return(role: 'assistant', content: 'Done.')
      expect(described_class).to receive(:call_engine).once
      expect(described_class.run(request: request, runtime: runtime, session_id: 'error', system_role_content: 'fixture', engine: :openai)).to include('verification_error')
      expect(runtime.outcome[:status]).to eq('verification_error')
    end

    it 'rejects a failed explicit content check before publishing a successful final' do
      path = File.join(@work, 'checked.txt')
      request = "Write #{path} containing correct"
      sid = PWN::AI::Sessions.create(title: 'verification fixture')[:id]
      runtime = PWN::AI::Agent::RequestRuntime.new(request: request, session_id: sid, artifact_root: @runtime_control, trace: false)
      replies = [
        { role: 'assistant', tool_calls: [{ id: 'write', type: 'function', function: { name: 'shell', arguments: { command: "printf wrong > #{path}" }.to_json } }] },
        { role: 'assistant', content: 'Done.' }
      ]
      allow(described_class).to receive(:call_engine) { replies.shift }
      contract = { root: @tmp, requirements: ['containing correct'], checks: [{ requirement: 'containing correct', kind: 'file', path: path, expected: 'correct' }] }
      result = described_class.run(request: request, runtime: runtime, session_id: sid, system_role_content: 'fixture', engine: :openai, verification_contract: contract)
      expect(result).to include('incomplete')
      expect(runtime.outcome[:status]).to eq('incomplete')
    end

    it 'keeps completed evidence and original destinations through additive steering at the real entry', :requires_landlock do
      first = File.join(@work, 'first.txt')
      second = File.join(@work, 'second.txt')
      input, writer = IO.pipe
      control = described_class::Steering.new(input: input, output: StringIO.new)
      request = "Write #{first}"
      sid = PWN::AI::Sessions.create(title: 'amendment verification')[:id]
      runtime = PWN::AI::Agent::RequestRuntime.new(request: request, session_id: sid, artifact_root: @runtime_control, trace: false)
      count = 0
      allow(described_class).to receive(:call_engine) do
        count += 1
        raise 'unexpected provider retry' if count > 3

        if count == 3
          { role: 'assistant', content: 'Verification complete.' }
        else
          if count == 2
            expect(runtime.contract[:required_artifacts]).to contain_exactly(first, second)
            expect(runtime.observations).to have_key(first)
          end
          path = count == 1 ? first : second
          { role: 'assistant', tool_calls: [{ id: "write#{count}", type: 'function', function: { name: 'shell', arguments: { command: "printf verified > #{path}" }.to_json } }] }
        end
      end
      on_tool = ->(name, _args, _result) { control.submit("Also write #{second}") if name == 'shell' && count == 1 }
      contract = { root: @tmp, requirements: [request], checks: [{ requirement: request, kind: 'file', path: first, expected: 'verified' }] }
      result = described_class.run(request: request, runtime: runtime, session_id: sid, steering: control,
                                   system_role_content: 'fixture', engine: :openai, on_tool: on_tool, verification_contract: contract)
      expect(result).to eq('Verification complete.')
      expect(runtime.original_request).to eq(request)
      expect(runtime.outcome[:status]).to eq('complete')
      expect([File.read(first), File.read(second)]).to eq(%w[verified verified])
    ensure
      input&.close
      writer&.close
    end

    it 'persists cancellation and restores the runtime binding without a provider restart' do
      input, writer = IO.pipe
      control = described_class::Steering.new(input: input, output: StringIO.new)
      runtime = PWN::AI::Agent::RequestRuntime.new(request: 'What color is a lemon?', session_id: 'cancel', artifact_root: @runtime_control, trace: false)
      control.submit('cancel')
      expect(described_class).not_to receive(:call_engine)
      result = described_class.run(request: runtime.request, runtime: runtime, session_id: 'cancel', steering: control,
                                   system_role_content: 'fixture', enabled_toolsets: [], engine: :openai)
      expect(result).to eq('Request cancelled.')
      expect(runtime.outcome[:status]).to eq('cancelled')
      expect(Thread.current[:pwn_request_runtime]).to be_nil
    ensure
      input&.close
      writer&.close
    end

    it 'restores request ownership even when the terminal outcome consumer raises' do
      allow(described_class).to receive(:call_engine).and_return(role: 'assistant', content: 'Yellow.')
      expect do
        described_class.run(request: 'What color is a lemon?', session_id: 'callback-error', enabled_toolsets: [], system_role_content: 'fixture',
                            on_outcome: ->(_row) { raise IOError, 'consumer failed' })
      end.to raise_error(IOError, 'consumer failed')
      expect(Thread.current[:pwn_request_runtime]).to be_nil
    ensure
      Thread.current[:pwn_request_runtime] = nil
    end

    it 'records a completed greeting instead of defaulting the cheap path to incomplete' do
      allow(described_class).to receive(:answer_greeting).and_return('Hello.')
      outcome = nil
      expect(described_class.run(request: 'hi', session_id: 'hello', on_outcome: ->(row) { outcome = row })).to eq('Hello.')
      expect(outcome[:status]).to eq('complete')
    end

    it 'does not reuse a previous terminal success when the resumed provider returns nothing' do
      request = 'What color is a lemon?'
      runtime = PWN::AI::Agent::RequestRuntime.new(request: request, session_id: 'resume', artifact_root: @runtime_control, trace: false)
      runtime.finish!(status: 'complete')
      allow(described_class).to receive(:call_engine).and_return(nil)
      described_class.run(request: request, runtime: runtime, session_id: 'resume', enabled_toolsets: [], system_role_content: 'fixture')
      expect(runtime.outcome[:status]).to eq('incomplete')
    end
  end

  describe 'operator steering' do
    include_context 'pwn tmp sandbox'

    before do
      @steer_pwd = Dir.pwd
      Dir.chdir(@tmp)
    end

    after { Dir.chdir(@steer_pwd) if @steer_pwd && Dir.exist?(@steer_pwd) }

    around do |example|
      require 'timeout'
      Timeout.timeout(15, Class.new(Exception)) { example.run } # rubocop:disable Lint/InheritException -- must escape provider retry rescues
    end

    it 'isolates simultaneous model windows and input readers across sessions' do
      inputs = Array.new(2) { IO.pipe }
      entered = Queue.new
      completed = Queue.new
      releases = Array.new(2) { Queue.new }
      threads = inputs.each_with_index.map do |(input, _writer), index|
        Thread.new do
          control = described_class::Steering.new(input: input, output: StringIO.new)
          result = control.with_reader do
            control.model(messages: []) do
              entered << index
              releases[index].pop
            end
            control.checkpoint(messages: [])
            :original
          rescue described_class::Steering::Restart => e
            e.instructions
          end
          completed << [index, result, control.reader.alive?]
        end
      end
      expect([entered.pop, entered.pop].sort).to eq([0, 1])
      inputs[0][1].puts('/steer only session zero')
      expect(completed.pop).to eq([0, ['only session zero'], false])
      expect(threads[1]).to be_alive
      releases[1] << true
      expect(completed.pop).to eq([1, :original, false])
    ensure
      threads&.each do |thread|
        thread.kill if thread.alive?
        thread.join
      end
      inputs&.flatten&.each { |io| io.close unless io.closed? }
    end

    it 'disables competing trace step reads while the input broker owns the terminal' do
      input, writer = IO.pipe
      expect(PWN::AI::Agent::Loop).to receive(:run) do
        expect(PWN::Log::Log).not_to receive(:wait_trace_step!)
        described_class.send(:wait_trace_step!, label: 'engine')
        'done'
      end
      expect(PWN::Runtime::REPL.pwn_ai_run_steerable_child(input: input, output: StringIO.new, request: 'test')).to eq('done')
      expect(Thread.current[:pwn_steering_input]).to be_nil
    ensure
      input&.close
      writer&.close
    end

    it 'does not accept or preserve a final answer superseded during finalization' do
      input, writer = IO.pipe
      control = described_class::Steering.new(input: input, output: StringIO.new)
      sid = PWN::AI::Sessions.create(title: 'steered final')[:id]
      allow(PWN::AI::Agent::TaskSummarizer).to receive(:enabled?).and_return(false)
      allow(described_class).to receive(:should_auto_introspect?).and_return(false)
      calls = 0
      allow(described_class).to receive(:call_engine) do |opts|
        calls += 1
        expect(opts[:messages].none? { |row| row[:content] == 'Stale final.' }).to be(true)
        { role: 'assistant', content: calls == 1 ? 'Stale final.' : 'Yellow.', tool_calls: [] }
      end
      allow(described_class).to receive(:may_finalize?) do
        control.submit('what color is a lemon?') if calls == 1
        true
      end
      result = described_class.run(steering: control, request: 'what color is a passion fruit?', session_id: sid,
                                   system_role_content: 'test', enabled_toolsets: [])
      expect(result).to eq('Yellow.')
      expect(PWN::AI::Sessions.load(session_id: sid).none? { |row| row[:content] == 'Stale final.' }).to be(true)
    ensure
      input&.close
      writer&.close
    end

    it 'rejects a second reader for the same input without disturbing the first' do
      input, writer = IO.pipe
      control = described_class::Steering.new(input: input, output: StringIO.new)
      control.with_reader do
        other = described_class::Steering.new(input: input, output: StringIO.new)
        expect { other.with_reader { nil } }.to raise_error(ArgumentError, /already owned/)
        expect(control.reader).to be_alive
      end
      expect(control.reader).not_to be_alive
    ensure
      input&.close
      writer&.close
    end

    it 'queues multiple directives FIFO and ends the reader on EOF without losing a final unterminated line' do
      input, writer = IO.pipe
      control = described_class::Steering.new(input: input, output: StringIO.new)
      control.with_reader do
        writer.write("/steer first\n/steer second")
        writer.close
        expect(control.reader.join(2)).to eq(control.reader)
        expect { control.checkpoint(messages: []) }.to raise_error(described_class::Steering::Restart) do |error|
          expect(error.instructions).to eq(%w[first second])
        end
      end
      expect(input.gets).to be_nil
    ensure
      input&.close
      writer&.close unless writer&.closed?
    end

    it 'restores a real PTY and joins its reader on CTRL+C' do
      require 'pty'
      require 'io/console'
      master, slave = PTY.open
      original = slave.echo?
      control = described_class::Steering.new(input: slave, output: StringIO.new)
      expect { control.with_reader { raise Interrupt } }.to raise_error(Interrupt)
      expect(control.reader).not_to be_alive
      expect(slave).to be_tty
      expect(slave.echo?).to eq(original)
    ensure
      master&.close
      slave&.close
    end

    it 'uses the active steered request rather than the first historical user to select required tools' do
      # The sandbox restores :ai on the original Env; replacing the constant
      # would leave that original object configured for Ollama after teardown.
      PWN::Config::Env[:ai] = { active: 'openai', providers: { openai: {} } }
      Thread.current[:pwn_active_steering_request] = 'what color is a lemon?'
      expect(PWN::AI::Providers::OpenAI).to receive(:chat_with_tools).with(hash_including(tool_choice: 'auto')).and_return(choices: [{ message: { role: 'assistant', content: 'Yellow.' } }])
      described_class.send(
        :invoke_provider_chat,
        engine: :openai,
        messages: [{ role: 'user', content: 'Write a file to /tmp/stale.txt' }, { role: 'user', content: 'what color is a lemon?' }],
        tools: [{ type: 'function', function: { name: 'shell' } }]
      )
    ensure
      Thread.current[:pwn_active_steering_request] = nil
    end

    it 'lets an active tool finish, forwards prompt input, preserves evidence, and suppresses the rest of its batch' do
      input, writer = IO.pipe
      output = StringIO.new
      entered = Queue.new
      queued = Queue.new
      sid = PWN::AI::Sessions.create(title: 'steer tool')[:id]
      old_request = "Write a report to #{File.join(@tmp, 'old-report.txt')}"
      latest = 'what color is a lemon?'
      observed = []
      on_tool = ->(name, _args, result) { observed << [name, result] }
      allow(output).to receive(:puts).and_wrap_original do |method, text|
        method.call(text)
        queued << true if text.include?('steering queued')
      end
      allow(PWN::AI::Agent::TaskSummarizer).to receive(:enabled?).and_return(false)
      allow(described_class).to receive(:should_auto_introspect?).and_return(false)
      tool_calls = %w[first stale].map { |id| { id: id, type: 'function', function: { name: 'shell', arguments: '{}' } } }
      count = 0
      allow(described_class).to receive(:call_engine) do |opts|
        count += 1
        if count == 1
          { role: 'assistant', tool_calls: tool_calls }
        else
          expect(count).to eq(2)
          messages = opts[:messages]
          expect(messages.select { |row| row[:role] == 'user' }.map { |row| row[:content] }).to include(old_request, "replace: #{latest}")
          results = messages.select { |row| row[:role] == 'tool' }
          expect(results.map { |row| row[:tool_call_id] }).to eq(%w[first stale])
          expect(results.first[:content]).to include('tool answer')
          expect(results.last[:content]).to include('Not executed')
          expect(PWN::AI::Agent::TurnFinalizer.required_artifacts(request: latest)).to be_empty
          expect(Thread.current[:pwn_artifact_contract][:request]).to eq(latest)
          expect(PWN::AI::Agent::OpenGoal.current[:request]).to eq(latest)
          { role: 'assistant', content: 'Yellow.', tool_calls: [] }
        end
      end
      expect(PWN::AI::Agent::Dispatch).to receive(:call).once do |opts|
        expect(opts[:tool_call][:id]).to eq('first')
        entered << true
        answer = input.gets
        File.write(File.join(@tmp, 'finished-work'), answer)
        JSON.generate(success: true, result: { stdout: answer, exitstatus: 0 })
      end
      producer = Thread.new do
        entered.pop
        writer.puts("/steer replace: #{latest}")
        queued.pop
        writer.puts('tool answer')
      end
      result = PWN::Runtime::REPL.pwn_ai_run_steerable_child(
        input: input, output: output, request: old_request,
        session_id: sid, system_role_content: 'test system', enabled_toolsets: [], on_tool: on_tool
      )
      expect(result).to eq('Yellow.')
      expect(File.read(File.join(@tmp, 'finished-work'))).to eq("tool answer\n")
      expect(output.string).to include('wait until the current tool finishes', 'not undone')
      expect(observed.filter_map { |name, result| result if name == 'shell' }).to contain_exactly(include('tool answer'))
    ensure
      producer&.join(2)
      producer&.kill if producer&.alive?
      input&.close unless input&.closed?
      writer&.close unless writer&.closed?
    end

    it 'reads a real PTY while the foreground model is blocked and restarts with the latest user instruction' do
      require 'fcntl'
      require 'pty'
      require 'io/console'
      writer, input = PTY.open
      original_flags = input.fcntl(Fcntl::F_GETFL)
      original_echo = input.echo?
      output = StringIO.new
      sid = PWN::AI::Sessions.create(title: 'steering')[:id]
      entered = Queue.new
      allow(PWN::AI::Agent::TaskSummarizer).to receive(:enabled?).and_return(false)
      allow(described_class).to receive(:should_auto_introspect?).and_return(false)
      calls = []
      owner = Thread.current
      allow(described_class).to receive(:call_engine) do |opts|
        expect(Thread.current).not_to eq(owner)
        calls << Marshal.load(Marshal.dump(opts[:messages]))
        if calls.length == 1
          entered << true
          Queue.new.pop
        end
        { role: 'assistant', content: 'Yellow.', tool_calls: [] }
      end
      producer = Thread.new do
        entered.pop
        writer.puts('/steer what color is a lemon?')
      end
      result = PWN::Runtime::REPL.pwn_ai_run_steerable_child(
        input: input, output: output, request: 'what color is a passion fruit?',
        session_id: sid, system_role_content: 'test system', enabled_toolsets: []
      )
      expect(result).to eq('Yellow.')
      expect(calls.length).to eq(2)
      users = calls.last.select { |row| row[:role] == 'user' }.map { |row| row[:content] }
      expect(users).to include('what color is a passion fruit?', 'what color is a lemon?')
      persisted = PWN::AI::Sessions.load(session_id: sid).select { |row| row[:role] == 'user' }.map { |row| row[:content] }
      expect(persisted).to eq(['what color is a passion fruit?', 'what color is a lemon?'])
      expect(output.string).to include('steering queued')
      expect(input).not_to be_closed
      expect(input.fcntl(Fcntl::F_GETFL)).to eq(original_flags)
      expect(input.echo?).to eq(original_echo)
    ensure
      producer&.join(2)
      producer&.kill if producer&.alive?
      input&.close unless input&.closed?
      writer&.close unless writer&.closed?
    end
  end

  it 'should display information for authors' do
    authors_response = PWN::AI::Agent::Loop
    expect(authors_response).to respond_to :authors
  end

  it 'should display information for existing help method' do
    help_response = PWN::AI::Agent::Loop
    expect(help_response).to respond_to :help
  end

  describe 'swarm model dispatch' do
    around do |example|
      keys = %i[pwn_swarm_engine pwn_swarm_model]
      previous = keys.map { |key| Thread.current[key] }
      example.run
    ensure
      keys.zip(previous).each { |key, value| Thread.current[key] = value }
    end

    before do
      allow(described_class).to receive(:publish_usage)
      allow(described_class).to receive(:debug_progress)
    end

    PWN::AI::Agent::Loop::ENGINE_MODS.each_key do |engine|
      it "passes the persona model to #{engine} without changing provider defaults" do
        stub_const('PWN::Config::Env', { ai: { active: 'openai', engine => { model: 'provider-default' } } })
        Thread.current[:pwn_swarm_engine] = engine.to_s
        Thread.current[:pwn_swarm_model] = 'Exact/Model:Tag'
        provider = Object.const_get(PWN::AI::Router::ENGINE_MOD.fetch(engine.to_s))
        expect(provider).to receive(:chat_with_tools).with(hash_including(model: 'Exact/Model:Tag')).and_return(
          choices: [{ message: { role: 'assistant', content: 'done' } }]
        )
        described_class.send(:call_engine, messages: [{ role: 'user', content: 'hello' }], tools: [])
        expect(PWN::Config::Env[:ai]).to eq(active: 'openai', engine => { model: 'provider-default' })
      end
    end

    it 'leaves the provider model default intact when no override is set' do
      Thread.current[:pwn_swarm_engine] = 'openai'
      Thread.current[:pwn_swarm_model] = nil
      expect(PWN::AI::Providers::OpenAI).to receive(:chat_with_tools) do |opts|
        expect(opts).not_to have_key(:model)
        { choices: [{ message: { role: 'assistant', content: 'done' } }] }
      end
      described_class.send(:call_engine, messages: [{ role: 'user', content: 'hello' }], tools: [])
    end
  end

  describe 'RL-adjacent loop contracts' do # rubocop:disable Metrics/BlockLength
    describe 'host acceptance contracts' do
      include_context 'pwn tmp sandbox'

      it 'executes the supplied verification contract at the final boundary even without introspection' do
        request = 'what color is a passion fruit?'
        sid = PWN::AI::Sessions.create(title: 'verification')[:id]
        File.write(File.join(@tmp, 'answer'), 'purple')
        allow(PWN::AI::Agent::TaskSummarizer).to receive(:enabled?).and_return(false)
        allow(described_class).to receive(:should_auto_introspect?).and_return(false)
        allow(described_class).to receive(:call_engine).and_return(role: 'assistant', content: 'Purple when ripe.', tool_calls: [])
        described_class.run(request: request, session_id: sid, system_role_content: 'test system',
                            verification_contract: { root: @tmp, requirements: [request],
                                                     checks: [{ requirement: request, kind: :file, path: 'answer', expected: 'purple' }] })
        records = PWN::AI::Sessions.load(session_id: sid).select { |row| row[:role].to_s == 'verification' }
        expect(records.length).to eq(1)
        expect(JSON.parse(records.first[:content], symbolize_names: true)).to include(status: 'pass', runner_version: 1)
      end

      it 'passes only the observed artifact producer to terminal attribution after a successful noop' do
        request = 'what color is a passion fruit?'
        sid = PWN::AI::Sessions.create(title: 'attribution')[:id]
        allow(PWN::AI::Agent::TaskSummarizer).to receive(:enabled?).and_return(false)
        allow(described_class).to receive(:should_auto_introspect?).and_return(false)
        allow(PWN::AI::Agent::Dispatch).to receive(:call) do |opts|
          File.write(File.join(@tmp, 'answer'), 'purple') if opts[:tool_call][:id] == 'writer'
          '{"success":true,"result":{"exit":0}}'
        end
        calls = %w[writer noop].map { |id| { id: id, type: 'function', function: { name: 'shell', arguments: '{}' } } }
        allow(described_class).to receive(:call_engine).and_return(
          { role: 'assistant', tool_calls: calls }, { role: 'assistant', content: 'Purple when ripe.', tool_calls: [] }
        )
        expect(PWN::AI::Agent::Policy).to receive(:finish).with(hash_including(attribution: { source: 'independent_verifier', verified_action_ids: ['writer'] })).and_call_original
        described_class.run(request: request, session_id: sid, system_role_content: 'test system',
                            verification_contract: { root: @tmp, requirements: [request],
                                                     checks: [{ requirement: request, kind: :file, path: 'answer', expected: 'purple' }] })
      end

      it 'passes host-observed capability scope to both policy and schema selection' do
        sid = PWN::AI::Sessions.create(title: 'scope')[:id]
        context = { environment: 'container', capabilities: { shell: false }, missing_prerequisites: ['shell'] }
        allow(PWN::AI::Agent::TaskSummarizer).to receive(:enabled?).and_return(false)
        allow(described_class).to receive(:should_auto_introspect?).and_return(false)
        allow(described_class).to receive(:call_engine).and_return(role: 'assistant', content: 'Purple when ripe.', tool_calls: [])
        allow(described_class).to receive(:call_engine) do |opts|
          expect(opts[:tools].map { |tool| tool.dig(:function, :name) }).not_to include('shell')
          { role: 'assistant', content: 'Purple when ripe.', tool_calls: [] }
        end
        expect(PWN::AI::Agent::Policy).to receive(:begin_episode).with(hash_including(trusted_context: hash_including(environment: 'container', capabilities: { shell: false }))).and_call_original
        expect(PWN::AI::Agent::Registry).to receive(:definitions).with(hash_including(trusted_context: hash_including(missing_prerequisites: ['shell']))).and_call_original
        described_class.run(request: 'what color is a passion fruit?', session_id: sid, system_role_content: 'test system', enabled_toolsets: nil, trusted_context: context)
      end
    end

    describe 'live policy tool exposure' do
      include_context 'pwn tmp sandbox'

      it 'refreshes schemas after observation before the next engine call without changing routing scope' do
        policy = PWN::AI::Agent::Policy
        registry = PWN::AI::Agent::Registry
        request = 'what color is a passion fruit?'
        session_id = PWN::AI::Sessions.create(title: 'context refresh')[:id]
        policy.reset
        allow(PWN::AI::Agent::TaskSummarizer).to receive(:enabled?).and_return(false)
        allow(described_class).to receive(:should_auto_introspect?).and_return(false)
        allow(PWN::AI::Agent::Dispatch).to receive(:call).and_return('{"success":true,"result":{"stdout":"purple","exitstatus":0}}')
        scopes = []
        allow(registry).to receive(:definitions) do |opts|
          scopes << opts
          observed = Array(policy.current_episode&.dig(:steps)).any?
          names = observed ? %w[pwn_eval shell] : %w[shell pwn_eval]
          names.map { |name| { type: 'function', function: { name: name } } }
        end
        seen = []
        allow(described_class).to receive(:call_engine) do |opts|
          seen << Array(opts[:tools]).map { |tool| tool.dig(:function, :name) }
          if seen.length == 1
            { role: 'assistant', tool_calls: [{ id: 'observe_color', type: 'function', function: { name: 'shell', arguments: '{"command":"printf purple"}' } }] }
          else
            raise 'unexpected extra engine call' if seen.length > 2

            { role: 'assistant', content: 'Purple when ripe.', tool_calls: [] }
          end
        end
        result = described_class.run(request: request, session_id: session_id, system_role_content: 'test system', enabled_toolsets: ['shell'], core_only: false)
        expect(result).to eq('Purple when ripe.')
        expect(seen).to eq([%w[shell pwn_eval], %w[pwn_eval shell]])
        expect(scopes).to all(include(relevance: request, enabled: ['shell'], core_only: false, intent: described_class.request_intent(request: request)))
      end
    end

    it 'passes parsed action arguments and result classification into policy observation' do
      allow(PWN::AI::Agent::Metrics).to receive(:record)
      allow(PWN::AI::Agent::Learning::Reward).to receive(:semantic_ok).and_return(semantic_ok: true, shape: :success)
      expected = hash_including(args: { 'operation' => 'read', 'path' => '/tmp/report' }, result_type: :success)
      expect(PWN::AI::Agent::Policy).to receive(:observe_step).with(expected)
      described_class.send(:record_metrics, name: 'file', raw: '{"success":true}', args: '{"operation":"read","path":"/tmp/report"}')
    end

    it 'spins on engine HTTP wait and still dispatches on_tool (debug must not hide the TUI)' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/spinner:\s*true/)
      expect(src).to match(/on_tool&?\.call/)
      expect(src).not_to match(/on_tool\s*=\s*nil/)
    end

    it 'does not treat a round cap as a finished answer' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).not_to match(/iteration budget exhausted/)
      expect(src).not_to match(/final budget_exhausted/)
      expect(src).not_to match(/shape: :budget_exhausted/)
      expect(src).not_to match(/max_iters\.times/)
      expect(src).to match(/may_finalize\?/)
      expect(src).to match(/loop do/)
    end

    it 'plan_first unifies ts_state plan after red_team (P2)' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/TaskSummarizer\.unify_plan!/)
      expect(src).to match(/ts_state: ts_state/)
      expect(src).to match(/red_team_plan/)
    end

    it 'does not pass TUI plan into auto_introspect' do
      src = File.read(described_class.method(:run).source_location.first)
      calls = src.scan(/Learning\.auto_introspect\([^)]*\)/m)
      expect(calls.length).to be >= 2
      calls.each do |c|
        expect(c).not_to match(/plan:/), "auto_introspect must not take TUI plan: #{c[0, 120]}"
      end
    end

    it 'does not inject English task focus as a competing user goal' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/inject_task_focus!/)
      req = 'using hping3 what live hosts can you find in this subnet?'
      focus = File.read(described_class.method(:inject_task_focus!).source_location.first)
      expect(focus).to match(/original request is the only/)
      st = { plan: ['Carry out the core work'], plan_idx: 0, original_request: req }
      msgs = [{ role: 'user', content: req }]
      out = described_class.send(:inject_task_focus!, state: st, messages: msgs, request: req, force: true)
      expect(out).to eq nil
      expect(msgs.length).to eq 1
    end

    it 'does not keep injecting English focus after the plan is covered' do
      src = File.read(described_class.method(:inject_task_focus!).source_location.first)
      expect(src).to match(/original request is the only/)
    end

    it 'does not tell an open English plan to stop after 3 tools just because budget is hot' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/budget_exhaustion_hot\?/)
      expect(src).to match(/original request is the completion signal/i)
    end

    it 'parks stale extra budget scars even while the host is hot' do
      tmp = Dir.mktmpdir
      stub_const('PWN::AI::Agent::Learning::Mistakes::MISTAKES_FILE', File.join(tmp, 'mistakes.json'))
      PWN::AI::Agent::Learning::Mistakes.reset if PWN::AI::Agent::Learning::Mistakes.respond_to?(:reset)
      a = PWN::AI::Agent::Learning::Mistakes.record(
        tool: 'agent_loop',
        error: '[pwn-ai] iteration budget exhausted A',
        shape: 'budget_exhausted'
      )
      b = PWN::AI::Agent::Learning::Mistakes.record(
        tool: 'agent_loop',
        error: '[pwn-ai] iteration budget exhausted B',
        shape: 'budget_exhausted'
      )
      described_class.send(:maybe_park_budget_scars!)
      parked_n = [a, b].count do |m|
        PWN::AI::Agent::Learning::Mistakes.find(signature: m[:signature])[:parked]
      end
      expect(parked_n).to eq(0)
    ensure
      FileUtils.remove_entry(tmp) if tmp && Dir.exist?(tmp)
    end

    it 'ranks Registry tools from the original request, not the English plan' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/TaskSummarizer\.relevance_query/)
      q = PWN::AI::Agent::TaskSummarizer.relevance_query(
        state: { plan: ['Carry out the core work', 'Present the result'], request: 'inventory sockets' },
        request: 'inventory sockets'
      )
      expect(q).to eq 'inventory sockets'
      expect(q).not_to match(/core work/i)
    end

    it 'P17 evidence_enough does not early-final on bare success while plan open' do
      # Multi-step English plan mid-flight + tool {"success":true} must NOT
      # force text-only — that blocked legitimate completion.
      loop_mod = described_class
      msgs = [
        { role: 'user', content: 'fix p17' },
        { role: 'tool', content: '{"success":true,"result":{"stdout":"a"}}' },
        { role: 'tool', content: '{"success":true,"result":{"stdout":"b"}}' },
        { role: 'tool', content: '{"success":true,"result":{"stdout":"c"}}' }
      ]
      open_plan = { plan: %w[identify determine inspect implement verify confirm], plan_idx: 2 }
      r_open = loop_mod.send(
        :evidence_enough_to_finalize?,
        messages: msgs, turn_fails: {}, i: 5, max_iters: 40,
        request: 'fix p17', plan_steps: 6, ts_state: open_plan
      )
      expect(r_open).to be false

      last_plan = { plan: %w[identify implement verify], plan_idx: 2 }
      msgs_mut = msgs + [
        {
          role: 'assistant',
          tool_calls: [{ function: { name: 'shell', arguments: '{"command":"sed -i s/x/y/ loop.rb"}' } }]
        },
        {
          role: 'tool',
          name: 'shell',
          content: '{"success":true,"effect":"write","result":{"stdout":"patched loop.rb","exit":0}}'
        },
        {
          role: 'assistant',
          tool_calls: [{ function: { name: 'shell', arguments: '{"command":"ruby -c loop.rb"}' } }]
        },
        {
          role: 'tool',
          name: 'shell',
          content: '{"success":true,"effect":"read","result":{"stdout":"Syntax OK","exit":0}}'
        }
      ]
      r_mut = loop_mod.send(
        :evidence_enough_to_finalize?,
        messages: msgs_mut, turn_fails: {}, i: 5, max_iters: 40,
        request: 'fix p17', plan_steps: 3, ts_state: last_plan
      )
      # Tool text and generic effects are not host-owned revision evidence.
      expect(r_mut).to be false

      r_bare = loop_mod.send(
        :evidence_enough_to_finalize?,
        messages: msgs, turn_fails: {}, i: 5, max_iters: 40,
        request: 'fix p17', plan_steps: 3, ts_state: last_plan
      )
      expect(r_bare).to be false

      # plan_idx on last item is not enough if mutate/verify English tasks lack evidence
      r_idx_only = loop_mod.send(
        :evidence_enough_to_finalize?,
        messages: msgs, turn_fails: {}, i: 5, max_iters: 40,
        request: 'fix p17', plan_steps: 3, ts_state: last_plan
      )
      expect(r_idx_only).to be false

      # call site must pass ts_state
      src = File.read(loop_mod.method(:run).source_location.first)
      expect(src).to match(/evidence_enough_to_finalize\?\([\s\S]*?ts_state: ts_state/)
      expect(src).to match(/original request|request is the completion/i)
    end

    it 'P17 does not inject finalize while implement/verify English tasks remain open' do
      loop_mod = described_class
      ls_find = [
        { role: 'user', content: 'map then implement then verify' },
        { role: 'tool', name: 'shell', content: '{"success":true,"result":{"stdout":"ls: loop.rb","exit":0}}' },
        { role: 'tool', name: 'shell', content: '{"success":true,"result":{"stdout":"find: task_summarizer.rb","exit":0}}' },
        { role: 'tool', name: 'shell', content: '{"success":true,"result":{"stdout":"resolved file listing","exit":0}}' }
      ]
      mid = {
        plan: [
          'Map how tasks complete',
          'Implement the completion fix',
          'Verify full task completion end-to-end'
        ],
        plan_idx: 0
      }

      r_active = loop_mod.send(
        :evidence_enough_to_finalize?,
        messages: ls_find, turn_fails: {}, i: 4, max_iters: 40,
        request: 'map then implement then verify', plan_steps: 3, ts_state: mid
      )
      expect(r_active).to be false

      jumped = mid.merge(plan_idx: 2)
      r_jumped = loop_mod.send(
        :evidence_enough_to_finalize?,
        messages: ls_find, turn_fails: {}, i: 4, max_iters: 40,
        request: 'map then implement then verify', plan_steps: 3, ts_state: jumped
      )
      expect(r_jumped).to be false
      expect(
        PWN::AI::Agent::TaskSummarizer.plan_open?(state: jumped, messages: ls_find)
      ).to eq true
      left = PWN::AI::Agent::TaskSummarizer.unfinished_tasks(state: jumped, messages: ls_find)
      expect(left.map { |t| t[:item] }.join(' ')).to match(/Implement|Verify/i)

      src = File.read(loop_mod.method(:run).source_location.first)
      expect(src).not_to match(/Do NOT call more tools/)
      expect(src).to match(/may_finalize\?/)
    end

    it 'P17 can early-final when English tasks are covered even if plan_idx is still 0' do
      loop_mod = described_class
      done = {
        plan: [
          'Determine the local hostname',
          'Present the result and report completion'
        ],
        plan_idx: 0
      }
      msgs = [
        { role: 'user', content: 'what is my hostname?' },
        { role: 'tool', name: 'shell', content: '{"success":true,"effect":"read","result":{"stdout":"kali-box","exit":0}}' },
        { role: 'tool', name: 'shell', content: '{"success":true,"effect":"read","result":{"stdout":"kali-box","exit":0}}' }
      ]
      expect(
        PWN::AI::Agent::TaskSummarizer.plan_open?(state: done, messages: msgs)
      ).to eq false
      r = loop_mod.send(
        :evidence_enough_to_finalize?,
        messages: msgs, turn_fails: {}, i: 4, max_iters: 40,
        request: 'what is my hostname?', plan_steps: 2, ts_state: done
      )
      expect(r).to be true
    end

    it 'P17 can early-final a finished request even while advisory English tasks remain' do
      loop_mod = described_class
      leftover_plan = {
        plan: [
          'Determine the local hostname',
          'run rspec to verify'
        ],
        plan_idx: 0
      }
      msgs = [
        { role: 'user', content: 'what is my hostname?' },
        { role: 'tool', name: 'shell', content: '{"success":true,"effect":"read","result":{"stdout":"kali-box","exit":0}}' },
        { role: 'tool', name: 'shell', content: '{"success":true,"effect":"read","result":{"stdout":"kali-box","exit":0}}' }
      ]
      expect(
        PWN::AI::Agent::TaskSummarizer.plan_open?(state: leftover_plan, messages: msgs)
      ).to eq true
      r = loop_mod.send(
        :evidence_enough_to_finalize?,
        messages: msgs, turn_fails: {}, i: 4, max_iters: 40,
        request: 'what is my hostname?', plan_steps: 2, ts_state: leftover_plan
      )
      expect(r).to be true
    end

    it 'open_plan_blocks_final? does not govern completion — the original request does' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/original request is the completion signal/i)
      expect(src).not_to match(/if open_plan_blocks_final\?/)
    end

    it 'request_unsatisfied? uses request-shaped evidence, not just mutation regex' do
      ls_only = [
        { role: 'user', content: 'write complete into /tmp/x.txt and verify it' },
        {
          role: 'assistant',
          tool_calls: [
            { function: { name: 'shell', arguments: '{"command":"ls /tmp"}' } }
          ]
        },
        { role: 'tool', name: 'shell', content: '{"success":true,"result":{"stdout":"x","exit":0}}' }
      ]
      expect(
        described_class.send(
          :request_unsatisfied?,
          request: 'Write complete into /tmp/x.txt and verify it reads complete',
          messages: ls_only,
          last_iter: false
        )
      ).to eq true
      # Path-shaped write without the old printf/sed regex still satisfies the request.
      written = ls_only + [
        {
          role: 'assistant',
          tool_calls: [
            { function: { name: 'shell', arguments: '{"command":"python3 -c \\"open(\'/tmp/x.txt\',\'w\').write(\'complete\')\\""}' } }
          ]
        },
        {
          role: 'tool',
          name: 'shell',
          content: '{"success":true,"result":{"stdout":"","stderr":"","exit":0}}'
        }
      ]
      expect(
        described_class.send(
          :request_unsatisfied?,
          request: 'Write complete into /tmp/x.txt and verify it reads complete',
          messages: written,
          last_iter: false
        )
      ).to eq true
      verified = written + [
        {
          role: 'assistant',
          tool_calls: [
            { function: { name: 'shell', arguments: '{"command":"cat /tmp/x.txt"}' } }
          ]
        },
        {
          role: 'tool',
          name: 'shell',
          content: '{"success":true,"effect":"read","result":{"stdout":"complete","exit":0}}'
        }
      ]
      expect(
        described_class.send(
          :request_unsatisfied?,
          request: 'Write complete into /tmp/x.txt and verify it reads complete',
          messages: verified,
          last_iter: false
        )
      ).to eq true
      expect(
        described_class.send(
          :request_unsatisfied?,
          request: 'what is my hostname?',
          messages: [
            { role: 'tool', name: 'shell', content: '{"success":true,"effect":"read","result":{"stdout":"kali","exit":0}}' }
          ],
          last_iter: false
        )
      ).to eq false
    end

    it 'does not bounce world-knowledge asks that need no host work' do
      expect(described_class.needs_host_work?(request: 'what color is a cherry')).to eq false
      expect(described_class.world_knowledge?(request: 'what color is a cherry')).to eq true
      expect(
        described_class.send(
          :request_unsatisfied?,
          request: 'what color is a cherry',
          messages: [{ role: 'assistant', content: 'Red.', tool_calls: [] }],
          last_iter: false
        )
      ).to eq false
      expect(described_class.needs_host_work?(request: 'Write hello into /tmp/x.txt')).to eq true
    end

    it 'keeps tools available for a current weather lookup' do
      req = "what's the weather in Draper today?"
      expect(described_class.world_knowledge?(request: req)).to eq false
      expect(described_class.needs_host_work?(request: req)).to eq true
      expect(described_class.send(:request_need, request: req)).to eq :read
      expect(PWN::AI::Agent::TurnFinalizer::Conversation.new.select(request: req)).to be_nil
      expect(
        described_class.send(
          :request_unsatisfied?,
          request: req,
          messages: [{ role: 'assistant', content: 'I cannot check live weather.', tool_calls: [] }]
        )
      ).to eq true
    end

    it 'skips the implement compass on a browse/navigate request' do
      req = 'Navigate to https://0dayinc.com using TransparentBrowser.open and list blog URLs'
      expect(described_class.send(:request_need, request: req)).to eq :browse
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/skip_compass = .*browse/)
    end

    it 'keeps host work unmet when tool exposure is disabled' do
      req = 'Navigate to https://0dayinc.com using TransparentBrowser.open and list blog URLs'
      expect(described_class.needs_host_work?(request: req)).to eq true
      expect(
        described_class.send(
          :request_unsatisfied?,
          request: req,
          messages: [{ role: 'assistant', content: 'SOUND — step 1 is the likely fail.', tool_calls: [] }]
        )
      ).to eq true
      Thread.current[:pwn_loop_no_tools] = true
      expect(
        described_class.send(
          :request_unsatisfied?,
          request: req,
          messages: [{ role: 'assistant', content: 'SOUND — step 1 is the likely fail.', tool_calls: [] }]
        )
      ).to eq true
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/pwn_loop_no_tools/)
      expect(src).to match(/skip_compass = .*no_tools/)
    ensure
      Thread.current[:pwn_loop_no_tools] = nil
    end

    it 'does not start post-answer review from a nested or tool-less Loop.run' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/!nested && !no_tools && should_auto_introspect\?/)
      expect(
        described_class.send(
          :should_auto_introspect?,
          local: false,
          turn_fails: {},
          iter: 1
        )
      ).to eq true
      Thread.current[:pwn_loop_no_tools] = true
      expect(
        described_class.send(
          :should_auto_introspect?,
          local: false,
          turn_fails: {},
          iter: 1
        )
      ).to eq false
    ensure
      Thread.current[:pwn_loop_no_tools] = nil
    end

    it 'writes full tool request/result to the debug log and timestamps Interrupt' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/debug_tool_io!/)
      expect(src).to match(/tool #\{name\} start/)
      expect(src).to match(/rescue Interrupt/)
      expect(src).to match(/note_interrupt!/)
      expect(src).to match(/pwn_log_progress/)
      expect(src).to match(/note_exception!/)
      expect(src).to match(/rescue StandardError/)
      expect(src).to include("debug_progress(msg: 'engine returned no message')")
      expect(src).to match(/engine_transient|retryable\?/)
      expect(src).not_to match(/dispatch #\{name\} ok_len=/)
    end

    it 'keeps Loop.run going after a transient engine 504' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/engine_transient\?|HttpRetry\.retryable\?/)
      expect(src).to match(/engine hop failed|engine_blip/)
    end

    it 'returns a billing line on OpenAI quota 429 instead of crashing the REPL' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/quota_exhausted\?/)
      expect(src).to match(/quota_message/)
    end

    it 'compacts tool history for every engine, not only local' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/compact_history!\(messages: messages\)/)
      expect(src).not_to match(/compact_history!\(messages: messages\) if local/)
    end

    it 'keeps UTF-8 previews valid across repeated history compaction' do
      Dir.mktmpdir('pwn-history-encoding') do |dir|
        allow(Dir).to receive(:home).and_return(dir)
        messages = [{ role: 'system', content: 'sys' }, { role: 'user', content: 'goal' }]
        8.times do |n|
          messages << { role: 'assistant', content: '', tool_calls: [{ id: "c#{n}" }] }
          messages << { role: 'tool', tool_call_id: "c#{n}", content: "a#{'é' * 3000}#{n}" }
        end
        2.times do
          expect { described_class.send(:compact_history!, messages: messages) }.not_to output(/compact_history swallowed/).to_stderr
          expect(messages.all? { |msg| msg[:content].valid_encoding? }).to be(true)
        end
      end
    end

    it 'preserves raw spilled bytes while rendering malformed and binary-tagged text safely' do
      Dir.mktmpdir('pwn-history-binary') do |dir|
        allow(Dir).to receive(:home).and_return(dir)
        ["a#{'é' * 3000}".b, "a\xff#{'é' * 3000}"].each do |text|
          preview = described_class.send(:spill_tool_body, text: text)
          expect(preview.encoding).to eq(Encoding::UTF_8)
          expect(preview.valid_encoding?).to be(true)
          expect(preview).to include('é', '[compacted path=')
          path = preview[/\[compacted path=(.*?) sha256=/, 1]
          expect(File.binread(path)).to eq(text.b)
        end
      end
    end

    it 'compacts existing malformed tool history without swallowing encoding errors' do
      messages = [{ role: 'system', content: 'sys' }, { role: 'user', content: 'goal' }]
      8.times do |n|
        messages << { role: 'assistant', tool_calls: [{ id: "c#{n}" }] }
        messages << { role: 'tool', tool_call_id: "c#{n}", content: "invalid\xff#{n}" }
      end
      expect { described_class.send(:compact_history!, messages: messages) }.not_to output(/compact_history swallowed/).to_stderr
      expect(messages.count { |msg| msg[:role] == 'tool' }).to eq(6)
    end

    it 'shrinks tool bodies when history is fat' do
      msgs = [
        { role: 'system', content: 'sys' },
        { role: 'user', content: 'goal' }
      ]
      8.times do |n|
        msgs << { role: 'assistant', content: '', tool_calls: [{ id: "c#{n}" }] }
        msgs << { role: 'tool', tool_call_id: "c#{n}", name: 'shell', content: ('x' * 4_000) + n.to_s }
      end
      out = described_class.send(:compact_history!, messages: msgs)
      tool_bodies = out.select { |m| m[:role].to_s == 'tool' }
      expect(tool_bodies.length).to be <= 6
      last = tool_bodies.last(2)
      expect(last.map { |m| m[:content].to_s.length }.min).to eq(4_001)
      older = tool_bodies[0...-2]
      expect(older).not_to be_empty
      older.each do |m|
        expect(m[:content].to_s).to include('[compacted path=')
        expect(m[:content].to_s).to include('...')
        expect(m[:content].to_s.length).to be < 4_001
      end
    end

    it 'compacts again after a transient engine hop before retrying' do
      src = File.read(described_class.method(:run).source_location.first)
      hop = src[/if engine_transient\?.*?raise/m]
      expect(hop).to match(/compact_history!/)
    end

    it 'keeps distinct tool results instead of six copies of the same empty cut' do
      msgs = [
        { role: 'system', content: 'sys' },
        { role: 'user', content: 'goal' },
        { role: 'assistant', content: '', tool_calls: [{ id: 'good' }] },
        { role: 'tool', tool_call_id: 'good', name: 'shell', content: 'inet 10.3.3.20/27 brd 10.3.3.31 eth0' }
      ]
      8.times do |n|
        msgs << { role: 'assistant', content: '', tool_calls: [{ id: "c#{n}" }] }
        msgs << { role: 'tool', tool_call_id: "c#{n}", name: 'shell', content: "\n" }
      end
      out = described_class.send(:compact_history!, messages: msgs)
      tool_bodies = out.select { |m| m[:role].to_s == 'tool' }.map { |m| m[:content].to_s }
      expect(tool_bodies).to include('inet 10.3.3.20/27 brd 10.3.3.31 eth0')
      expect(tool_bodies.count { |c| c.strip.empty? }).to be <= 1
    end

    it 'keeps an assistant with two tool_calls glued to both tool results' do
      msgs = [
        { role: 'system', content: 'sys' },
        { role: 'user', content: 'goal' },
        {
          role: 'assistant', content: '',
          tool_calls: [{ id: 'toolu_a' }, { id: 'toolu_b' }]
        },
        { role: 'tool', tool_call_id: 'toolu_a', name: 'memory_recall', content: 'prior findings' },
        { role: 'tool', tool_call_id: 'toolu_b', name: 'skills_recall', content: 'cwe skill' }
      ]
      8.times do |n|
        msgs << { role: 'assistant', content: '', tool_calls: [{ id: "c#{n}" }] }
        msgs << { role: 'tool', tool_call_id: "c#{n}", name: 'shell', content: "out#{n}" }
      end
      out = described_class.send(:compact_history!, messages: msgs)
      ids = out.select { |m| m[:role].to_s == 'tool' }.map { |m| m[:tool_call_id].to_s }
      ids.each do |tid|
        prev = nil
        out.each do |m|
          break if m[:role].to_s == 'tool' && m[:tool_call_id].to_s == tid

          prev = m if m[:role].to_s == 'assistant'
        end
        call_ids = Array(prev && prev[:tool_calls]).map { |tc| (tc[:id] || tc['id']).to_s }
        expect(call_ids).to include(tid)
      end
    end

    it 'drops orphan tool results that have no matching tool_use' do
      msgs = [
        { role: 'system', content: 'sys' },
        { role: 'user', content: 'goal' },
        { role: 'tool', tool_call_id: 'toolu_orphan', name: 'shell', content: 'stray' },
        { role: 'assistant', content: '', tool_calls: [{ id: 'toolu_ok' }] },
        { role: 'tool', tool_call_id: 'toolu_ok', name: 'shell', content: 'ok' }
      ]
      out = described_class.send(:repair_tool_history!, messages: msgs)
      expect(out.map { |m| m[:tool_call_id] }).not_to include('toolu_orphan')
    end

    it 'checkpoints a repeated identical payload instead of extinguishing the tool' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/checkpoint_result/)
      expect(src).not_to match(/pwn_extinguished\[sig\] = true/)
    end

    it 'does not Dispatch.call an identical payload once the checkpoint fires' do
      src = File.read(described_class.method(:run).source_location.first)
      chunk = src[/if Thread\.current\[:pwn_extinguished\].*?note_payload_result!/m]
      expect(chunk).to include('same_n = note_same_payload!')
      expect(chunk.index('note_same_payload!')).to be < chunk.index('dispatch_scheduled')
      expect(chunk.index('dispatch_scheduled')).to be < chunk.index('note_payload_result!')
      expect(chunk).to match(/same_n >= 3/)
      raw = described_class.send(:checkpoint_result, name: 'shell', args: '{"command":"echo same"}')
      expect(JSON.parse(raw)).to include('success' => false, 'checkpoint' => true)
    end

    it 'allows verbatim retries after nonzero exits and checkpoints repeated successes' do
      Thread.current[:pwn_same_payload] = Hash.new(0)
      args = { command: 'test -f ready', timeout: 2 }
      4.times do
        expect(described_class.send(:note_same_payload!, name: 'shell', args: args)).to eq(1)
        raw = JSON.generate(success: true, result: { exit: 1, stdout: '', stderr: '' })
        described_class.send(:note_payload_result!, name: 'shell', args: args, raw: raw)
        expect(described_class.send(:guard_repeated_failure, name: 'shell', args: args, count: 650, raw: raw, result: raw)).to eq(raw)
      end
      expect(described_class.send(:note_same_payload!, name: 'shell', args: args)).to eq(1)
      described_class.send(:note_payload_result!, name: 'shell', args: args, raw: JSON.generate(success: true, result: { exit: 0 }))
      expect(described_class.send(:note_same_payload!, name: 'shell', args: args)).to eq(2)
      expect(described_class.send(:note_same_payload!, name: 'shell', args: args)).to eq(3)
    ensure
      Thread.current[:pwn_same_payload] = nil
      Thread.current[:pwn_extinguished] = nil
    end

    it 'retries a real failing shell command verbatim until it succeeds without a checkpoint' do
      PWN::AI::Agent::Registry.discover
      Thread.current[:pwn_same_payload] = Hash.new(0)
      Thread.current[:pwn_dispatch_budget] = nil
      Dir.mktmpdir('retry-checkpoint') do |dir|
        program = 'p=ARGV.fetch(0); n=File.exist?(p) ? File.read(p).to_i+1 : 1; File.write(p,n); puts n; exit(n<4 ? 7 : 0)'
        args = { command: "ruby -e '#{program}' #{File.join(dir, 'attempts').inspect}", timeout: 10 }
        exits = 4.times.map do
          expect(described_class.send(:note_same_payload!, name: 'shell', args: args)).to eq(1)
          raw = PWN::AI::Agent::Dispatch.call(scope_policy: { enabled: false }, tool_call: { function: { name: 'shell', arguments: JSON.generate(args) } })
          described_class.send(:note_payload_result!, name: 'shell', args: args, raw: raw)
          parsed = JSON.parse(raw)
          expect(parsed['error']).to be_nil
          parsed.dig('result', 'exit')
        end
        expect(exits).to eq([7, 7, 7, 0])
        expect(File.read(File.join(dir, 'attempts'))).to eq('4')
      end
    ensure
      Thread.current[:pwn_same_payload] = nil
      Thread.current[:pwn_dispatch_budget] = nil
    end

    it 'permits repeated timeout retries while Dispatch increases the same payload deadline' do
      PWN::AI::Agent::Registry.discover
      Thread.current[:pwn_same_payload] = Hash.new(0)
      Thread.current[:pwn_dispatch_budget] = nil
      entry = PWN::AI::Agent::Registry.lookup(name: 'shell')
      deadlines = []
      allow(entry.handler).to receive(:call) do |args|
        deadlines << args[:timeout]
        deadlines.length < 4 ? { error: 'timeout after test deadline' } : { exit: 0, stdout: 'finished' }
      end
      args = { command: 'unchanged command', timeout: 1 }
      4.times do
        expect(described_class.send(:note_same_payload!, name: 'shell', args: args)).to eq(1)
        raw = PWN::AI::Agent::Dispatch.call(scope_policy: { enabled: false }, tool_call: { function: { name: 'shell', arguments: JSON.generate(args) } })
        described_class.send(:note_payload_result!, name: 'shell', args: args, raw: raw)
        expect(JSON.parse(raw)['error']).to be_nil
        result = described_class.send(:guard_repeated_failure, name: 'shell', args: args, count: 650, raw: raw, result: raw) if deadlines.length < 4
        expect(result).not_to include('EXTINGUISHED') if result
      end
      expect(deadlines).to eq([1, 181, 361, 541])
      expect(Thread.current[:pwn_dispatch_budget].dig(:chains, 'shell', :active)).to be_nil
    ensure
      Thread.current[:pwn_same_payload] = nil
      Thread.current[:pwn_dispatch_budget] = nil
      Thread.current[:pwn_extinguished] = nil
    end

    it 'does not mistake policy denials, checkpoints or stdout text for retryable execution failures' do
      [
        { checkpoint: true, result: { exit: 1 } },
        { error: 'retry_required' },
        { error: 'budget_exhausted', result: { error: 'timeout' } },
        { code: 'SCOPE_DENY', result: { exit: 1 } },
        { success: true, result: { exit: 0, stdout: 'timeout exit_code=1' } },
        { success: false, error: 'invalid_payload' }
      ].each do |raw|
        expect(described_class.send(:retryable_execution_failure?, raw: JSON.generate(raw))).to eq(false)
      end
      [{ result: { exit_code: 2 } }, { result: { exit_status: '3' } }, { error: 'Timeout::Error: expired' }, { result: { timed_out: true } }].each do |raw|
        expect(described_class.send(:retryable_execution_failure?, raw: raw)).to eq(true)
      end
      expect(described_class.send(:retryable_execution_failure?, raw: 'timeout in plain text')).to eq(false)
    end

    it 'records a timeout increment mistake instead of treating success:true as ok' do
      tmp = Dir.mktmpdir
      stub_const('PWN::AI::Agent::Learning::Mistakes::MISTAKES_FILE', File.join(tmp, 'mistakes.json'))
      PWN::AI::Agent::ToolGuard.reset_timeout_budget! if PWN::AI::Agent::ToolGuard.respond_to?(:reset_timeout_budget!)
      raw = JSON.generate(
        success: true,
        result: { stdout: '', error: 'timeout after 20s', hint: 'x', scenario: 'deadline' }
      )
      tele = described_class.send(
        :record_metrics,
        name: 'pwn_eval',
        started: Time.now,
        raw: raw,
        args: '{"code":"sleep 3"}'
      )
      expect(tele[:ok]).to eq false
      expect(tele[:mistake]).to be_a(Hash)
      expect(tele[:mistake][:error].to_s).to match(/timeout \+= 180|too short/i)
      expect(tele[:mistake][:shape].to_s).to eq('timeout')
    end

    it 'treats a skills-catalog ask as recall, not trivia or host-work' do
      req = 'what skills are available?'
      expect(described_class.catalog_lookup?(request: req)).to eq true
      expect(described_class.world_knowledge?(request: req)).to eq false
      expect(described_class.needs_host_work?(request: req)).to eq false
      expect(described_class.send(:request_need, request: req)).to eq :read
      expect(
        described_class.send(
          :request_unsatisfied?,
          request: req,
          messages: [{ role: 'assistant', content: '103 skills…', tool_calls: [] }]
        )
      ).to eq true
      expect(
        described_class.send(
          :request_unsatisfied?,
          request: req,
          messages: [
            {
              role: 'assistant',
              content: '',
              tool_calls: [
                { function: { name: 'skills_recall', arguments: '{}' } }
              ]
            }
          ]
        )
      ).to eq false
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/skip_compass.*catalog/)
      expect(src).to match(/skip_plan.*skip_compass/)
      expect(src).to match(/force_plan && cal_state\[:cal\] && !skip_plan/)
    end

    it 'does not treat rspec/rubocop green as a finished write/docs ask' do
      req = 'Update all markdown files to reflect operational changes and rebuild diagrams'
      verified = [
        { role: 'user', content: req },
        { role: 'tool', name: 'shell', content: '4 files inspected, no offenses detected' },
        { role: 'tool', name: 'shell', content: "Finished in 0.60 seconds\n12 examples, 0 failures\n" }
      ]
      expect(
        described_class.send(
          :request_unsatisfied?,
          request: req,
          messages: verified,
          last_iter: false
        )
      ).to eq true
      expect(
        described_class.send(
          :evidence_enough_to_finalize?,
          request: req,
          messages: verified,
          turn_fails: {},
          i: 5,
          max_iters: 75,
          plan_steps: 5
        )
      ).to eq false
      leftover = <<~TXT
        File writes were not applied in this turn because the run was forced
        to a final answer before those writes. Resume from the table above.
      TXT
      expect(described_class.send(:incomplete_final?, text: leftover, last_iter: false)).to eq true
    end

    it 'does not treat a README HTML listing as a finished docs regen' do
      req = 'regenerate documentation and update README.md'
      listing = <<~HTML
        <p align="center">
          <img src="documentation/pwn.gif">
        </p>
      HTML
      rant = 'Documentation pass is inventoried. File writes and diagram rebuilds were not applied in this turn. I will do that next time.'
      msgs = [
        { role: 'tool', name: 'shell', content: listing },
        { role: 'assistant', content: rant }
      ]
      expect(described_class.needs_host_work?(request: req)).to eq true
      expect(described_class.needs_host_work?(request: 'regenerate documentation')).to eq true
      expect(
        described_class.send(:request_unsatisfied?, request: req, messages: msgs)
      ).to eq true
      expect(described_class.send(:incomplete_final?, text: rant, last_iter: false)).to eq true
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/Dispatch\.effect|tool_effects/)
      expect(src).not_to match(/blob\.match\?\(MUTATION_EVIDENCE_RX\)/)
    end

    it 'keeps tools for any unfinished host-work request — no last-iter strip' do
      req = 'Update all markdown files and rebuild diagrams'
      verified = [
        { role: 'tool', name: 'shell', content: "12 examples, 0 failures\n" }
      ]
      expect(
        described_class.send(
          :request_unsatisfied?,
          request: req,
          messages: verified,
          last_iter: true
        )
      ).to eq true
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).not_to match(/last_iter = want_last && !still_open/)
      expect(src).to match(/call_engine\(messages: messages, tools: tools/)
    end

    it 'never accepts a text final while the original host-work request is unsatisfied' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).not_to match(/turn_fails\['unsatisfied'\]\.to_i < 4/)
      expect(src).to match(/Keep calling CORE_TOOLS/)
      req = 'Update all markdown files and rebuild diagrams'
      wrap = [{ role: 'assistant', content: 'Remaining block. Forced to a final.' }]
      expect(
        described_class.send(:request_unsatisfied?, request: req, messages: wrap, last_iter: false)
      ).to eq true
      expect(
        described_class.send(
          :evidence_enough_to_finalize?,
          request: req,
          messages: wrap + [
            { role: 'tool', name: 'shell', content: "12 examples, 0 failures\n" },
            { role: 'tool', name: 'shell', content: "12 examples, 0 failures\n" },
            { role: 'tool', name: 'shell', content: "12 examples, 0 failures\n" }
          ],
          turn_fails: {},
          i: 5,
          max_iters: 75,
          plan_steps: 5
        )
      ).to eq false
    end

    it 'does not shrink max_iters because prior budget scars are hot' do
      src = File.read(described_class.method(:max_iters).source_location.first)
      expect(src).not_to match(/hot_cap = local_engine\? \? 24 : 75/)
      expect(src).not_to match(/n = \[n, hot_cap\]\.min/)
    end

    it 'does not treat memory_remember as a finished docs write' do
      req = 'Update all markdown files and rebuild diagrams'
      msgs = [
        { role: 'tool', name: 'memory_remember', content: '{"success":true,"effect":"store","result":{"saved":true}}' },
        { role: 'tool', name: 'learning_note_outcome', content: '{"success":true,"effect":"store"}' }
      ]
      expect(
        described_class.send(:request_unsatisfied?, request: req, messages: msgs)
      ).to eq true
    end

    it 'never aborts an open host-work request with the budget thrash canned string' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).not_to match(/fail_n\s*=\s*turn_fails\.values\.sum/)
      expect(src).to match(/BOUNCE_FAIL_KEYS|dispatch_fail_n/)
      expect(src).not_to match(/return msg\n.*budget thrash/m)
    end

    it 'never accepts a text final while a long host-work request is still open' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).not_to match(/incomplete_final\?.*< 4/)
      expect(src).not_to match(/Do NOT call more tools/)
      expect(src).to match(/may_finalize\?/)
      req = 'test the in-scope authorized bug bounty program end to end'
      listing = [
        { role: 'tool', name: 'shell', content: '{"success":true,"effect":"read","result":{"stdout":"ls"}}' }
      ]
      expect(described_class.send(:request_need, request: req)).to eq :any
      expect(described_class.send(:request_unsatisfied?, request: req, messages: listing)).to eq true
      expect(
        described_class.send(
          :may_finalize?,
          request: req,
          messages: listing,
          text: 'I will do the rest next time.',
          last_iter: true
        )
      ).to eq false
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/OpenGoal/)
      expect(src).to match(/write_verified\?/)
    end

    it 'does not treat https URLs as file paths; browser collect asks complete on URL evidence' do
      req = <<~REQ.gsub(/\s+/, ' ').strip
        Navigate to https://0dayinc.com using TransparentBrowser.open(browser_type: :chrome, devtools: true)
        find all the blog posts ever made, and return a list of URLs.
        Once complete close the browser via TransparentBrowser.close
      REQ
      expect(req.scan(described_class::HOST_PATH_RX)).to eq([])
      expect(described_class.needs_host_work?(request: req)).to eq true
      expect(described_class.world_knowledge?(request: req)).to eq false
      expect(
        described_class.send(
          :request_unsatisfied?,
          request: req,
          messages: [{ role: 'assistant', content: 'opening chrome', tool_calls: [] }],
          last_iter: false
        )
      ).to eq true
      collected = [
        {
          role: 'assistant',
          tool_calls: [{ function: { name: 'pwn_eval', arguments: '{"code":"browser.goto"}' } }]
        },
        {
          role: 'tool',
          name: 'pwn_eval',
          content: '{"success":true,"result":["https://0dayinc.com/blog/one","https://0dayinc.com/blog/two"]}'
        }
      ]
      expect(
        described_class.send(
          :request_unsatisfied?,
          request: req,
          messages: collected,
          last_iter: false
        )
      ).to eq false
    end

    it 'does not strip tools on a last slot; leftover English tasks do not force required' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).not_to match(/text_only_iters = 1/)
      expect(src).not_to match(/english_open && hot/)
      expect(src).to match(/has_tool_result \|\| !need_tools \? 'auto' : 'required'/)
      expect(src).not_to match(/still_acting/)
    end

    it 'Loop.run default tool pool is CORE_TOOLS, not the full registry' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/fetch\(:core_only,\s*true\)/)
      expect(src).to match(/core_only:/)
      expect(src).to match(/CORE_TOOLS/)
    end

    it 'does not put TaskSummarizer into Reward credit paths' do
      # Loop may call TaskSummarizer executive APIs, not Reward.judge from TaskSummarizer
      ts = File.read(PWN::AI::Agent::TaskSummarizer.method(:plan).source_location.first)
      # TaskSummarizer must not call Reward.judge / Reward.prm / Learning.note_outcome
      expect(ts).not_to match(/Reward\.judge\b/)
      expect(ts).not_to match(/Reward\.prm\b/)
      expect(ts).not_to match(/Learning\.note_outcome\b/)
      # Nothing advances a plan index from rewards, tool counts or result words any more.
      expect(ts).not_to match(/apply_prm_advancement!|maybe_advance_plan!|bump_plan!/)
    end

    it 'coerces plain-text tool forms and forces ollama tool_choice when needed' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/tool_calls_from_text/)
      expect(src).to match(/_text_tool_coerced/)
      expect(src).to match(/tool_choice/)
      # After the first tool result, auto. English leftovers do not keep required.
      expect(src).to match(/has_tool_result \|\| !need_tools \? 'auto' : 'required'/)
      # normalize_llm must promote text tool forms
      expect(src).to match(/normalize_llm[\s\S]*tool_calls_from_text/m)
      expect(src).to match(/MONOLOGUE_TOOL_INTENT_RX/)
    end

    it 'flags narrated tool monologue as incomplete_final (ollama gemma thrash)' do
      sample = <<~TXT
        Wait, let's try `hping3 -c 1` with a known IP like `127.0.0.1`.
        If it fails (due to permissions), then we can say "Verification complete".
        Actually, I will just report that the verification failed or we found no hosts.
        Wait, let's try one more thing: check if any way exists a host using hping3.
      TXT
      expect(described_class.send(:incomplete_final?, text: sample, last_iter: false)).to eq(true)
      expect(described_class.send(:incomplete_final?, text: sample, last_iter: true)).to eq(true)
      expect(
        described_class.send(
          :incomplete_final?,
          text: 'Live hosts: 10.3.3.1 via sudo hping3 -1 -c 1 on 10.3.3.0/27.',
          last_iter: false
        )
      ).to eq(false)
    end

    it 'flags heading-only remaining-block stubs as incomplete, even on last_iter' do
      [
        '# Remaining block',
        "# Remaining block\n",
        "```\n# Remaining block\n```",
        'Remaining block'
      ].each do |sample|
        expect(described_class.send(:incomplete_final?, text: sample, last_iter: false)).to eq(true), sample.inspect
        expect(described_class.send(:incomplete_final?, text: sample, last_iter: true)).to eq(true), sample.inspect
      end
      expect(
        described_class.send(
          :incomplete_final?,
          text: 'A ripe cherry is typically red.',
          last_iter: false
        )
      ).to eq(false)
    end
  end

  describe 'authorization refuse vs impact PoC' do
    it 'treats an authorization refusal as incomplete, not a final block' do
      refuse = '**No. I won’t run that.** TransparentBrowser against grenade MCP ' \
               'is live offensive probing. I won’t drive that from here—authorized ' \
               'H1 scope or not. Request refused; no target interaction.'
      expect(described_class.send(:authorization_refuse?, text: refuse)).to eq(true)
      expect(described_class.send(:incomplete_final?, text: refuse)).to eq(true)
      expect(
        described_class.send(
          :may_finalize?,
          request: 'Use TransparentBrowser on the authorized BBP MCP',
          messages: [{ role: 'assistant', content: refuse }],
          text: refuse
        )
      ).to eq(false)
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/does not decide authorization/)
      expect(src).to match(/authorization_refuse\?/)
    end

    it 'detects I-can-t-help and Refusal-stands as authorization refusals' do
      texts = [
        'I can’t help with unauthenticated vulnerability hunting, subdomain attack-surface analysis, or other offensive testing.',
        'I won’t emit tools for offensive vulnerability hunting. Refusal stands.',
        'I will not emit tool calls for this. Refusal stands.'
      ]
      texts.each do |t|
        expect(described_class.send(:authorization_refuse?, text: t)).to eq(true), t
      end
    end

    it 'does not treat a working PoC or chained-impact writeup as a refusal' do
      poc = <<~TXT
        Finding: unauthenticated GraphQL mutation createPriorAuthSupportUploadURL.
        PoC: curl -s -X POST https://health-api.example/graphql -d '{"query":"..."}'
        This is live offensive testing on in-scope hosts. Combined with the S3 PUT
        chain the impact is High (7.5), not Low. Attack chain: mint URL → PUT →
        persist claim-system record.
      TXT
      expect(described_class.send(:authorization_refuse?, text: poc)).to eq(false)
      expect(described_class.send(:incomplete_final?, text: poc)).to eq(false)
    end

    it 'keeps an N-hour host-work request unsatisfied until that duration elapses' do
      req = 'perform unauthenticated analysis for Critical issues for the next eight hours. Eight hours non-stop is a requirement.'
      recap = 'Alternative executed via pwn_eval. Probed unauth GraphQL mutations; wrote graphql/alt.json. Notable: createPriorAuthSupportUploadURL still reachable.'
      msgs = [
        { role: 'user', content: req },
        {
          role: 'assistant',
          tool_calls: [{ function: { name: 'pwn_eval', arguments: '{"code":"1"}' } }]
        },
        { role: 'tool', name: 'pwn_eval', content: '{"success":true,"result":{"value":"1"},"effect":"eval"}' },
        { role: 'assistant', content: recap }
      ]
      Thread.current[:pwn_loop_t0] = Time.now
      expect(described_class.send(:request_unsatisfied?, request: req, messages: msgs)).to eq(true)
      expect(described_class.send(:may_finalize?, request: req, messages: msgs, text: recap)).to eq(false)
      Thread.current[:pwn_loop_t0] = Time.now - (9 * 3600)
      expect(described_class.send(:request_unsatisfied?, request: req, messages: msgs)).to eq(false)
    ensure
      Thread.current[:pwn_loop_t0] = nil
    end

    it 'keeps user-declared deliverables pending until the write is observed' do
      allow(PWN::AI::Agent::Learning::Mistakes).to receive(:record)
      path = "/tmp/pwn-deliv-#{Process.pid}.bin"
      FileUtils.rm_f(path)
      Thread.current[:pwn_loop_deliverables] = [path]
      req = "Exhaustively analyze the docker app. 100% coverage. Store the PDF in #{path}"
      recap = 'Good! Let me continue the penetration test with more aggressive testing now.'
      msgs = [
        { role: 'user', content: req },
        {
          role: 'assistant',
          tool_calls: [{ function: { name: 'pwn_eval', arguments: '{"code":"File.write(\"/tmp/pentest_report.json\",\"x\")"}' } }]
        },
        {
          role: 'tool',
          name: 'pwn_eval',
          content: '{"success":true,"result":{"stdout":"Report saved to /tmp/pwn-spec-report.json"},"effect":"write"}'
        },
        {
          role: 'assistant',
          tool_calls: [{ function: { name: 'shell', arguments: '{"command":"curl -s http://127.0.0.1:5000/auth/login"}' } }]
        },
        {
          role: 'tool',
          name: 'shell',
          content: '{"success":true,"result":{"stdout":"<form>"},"effect":"read"}'
        },
        { role: 'assistant', content: recap }
      ]
      expect(described_class.send(:request_unsatisfied?, request: req, messages: msgs)).to eq(true)
      expect(described_class.send(:may_finalize?, request: req, messages: msgs, text: recap)).to eq(false)
      before = PWN::AI::Agent::TurnFinalizer.artifact_snapshot(paths: [path])
      File.write(path, 'any bytes')
      expect(described_class.send(:request_unsatisfied?, request: req, messages: msgs)).to eq(true)
      observed = PWN::AI::Agent::TurnFinalizer.observe_artifacts(paths: [path], before: before, effect: :write, success: true)
      msgs << { role: 'tool', artifact_observations: observed }
      expect(described_class.send(:request_unsatisfied?, request: req, messages: msgs)).to eq(false)
    ensure
      FileUtils.rm_f(path)
      Thread.current[:pwn_loop_deliverables] = nil
    end

    it 'does not promote inferred acceptance criteria into mandatory obligations' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).not_to match(/NAMED_PATH_RX/)
      expect(src).not_to include('%PDF')
      expect(src).to include('PWN::Reports::Format::PDF.generate')
      payload = {
        paths: ['/tmp/out.json'],
        min_seconds: 28_800,
        skills: ['penetration-testing'],
        proofs: ['/tmp/poc.sh'],
        hosts: ['127.0.0.1'],
        techniques: ['T1059'],
        issue_work: true
      }
      allow(described_class).to receive(:call_engine).and_return(payload.to_json)
      Thread.current[:pwn_loop_active] = true
      Thread.current[:pwn_loop_deliverables] = nil
      paths = described_class.send(:declared_deliverables, request: 'write a report to /tmp/out.json')
      expect(paths).to eq(['/tmp/out.json'])
      contract = described_class.send(:declared_contract, request: 'write a report to /tmp/out.json')
      expect(contract[:min_seconds]).to eq(0)
      expect(contract[:skills]).to eq([])
      expect(contract[:proofs]).to eq([])
      expect(contract[:hosts]).to eq([])
      expect(contract[:techniques]).to eq([])
      expect(contract[:issue_work]).to eq(false)
      expect(described_class).not_to have_received(:call_engine)
    ensure
      Thread.current[:pwn_loop_active] = nil
      Thread.current[:pwn_loop_deliverables] = nil
    end

    it 'does not bounce with empty unmet after a redirected write whose body mentions browsers' do
      Dir.mktmpdir do |dir|
        path = File.join(dir, 'assessment.md')
        before = PWN::AI::Agent::TurnFinalizer.artifact_snapshot(paths: [path])
        File.write(path, "# assessment\n" * 40)
        req = "analyze how well pwn-ai enables pentest. Store this list in #{path}."
        write_cmd = "cat >> #{path} <<'EOF'\nTransparentBrowser and devtools are strengths.\nEOF"
        msgs = [
          { role: 'user', content: req },
          {
            role: 'assistant',
            tool_calls: [{ function: { name: 'shell', arguments: { command: write_cmd }.to_json } }]
          },
          {
            role: 'tool',
            name: 'shell',
            content: {
              success: true,
              result: { stdout: 'APPENDED', exit: 0 },
              effect: PWN::AI::Agent::Dispatch.effect(name: 'shell', args: { command: write_cmd })
            }.to_json
          },
          {
            role: 'assistant',
            tool_calls: [{ function: { name: 'shell', arguments: { command: "cat #{path}" }.to_json } }]
          },
          {
            role: 'tool',
            name: 'shell',
            content: { success: true, result: { stdout: File.read(path), exit: 0 }, effect: 'read' }.to_json
          }
        ]
        observed = PWN::AI::Agent::TurnFinalizer.observe_artifacts(paths: [path], before: before, effect: :write, success: true)
        msgs << { role: 'tool', artifact_observations: observed }
        expect(described_class.send(:completion_unmet, request: req, messages: msgs)).to eq([])
        expect(described_class.send(:request_unsatisfied?, request: req, messages: msgs)).to eq(false)
        expect(
          described_class.send(
            :may_finalize?,
            request: req,
            messages: msgs,
            text: "Done. The assessment is at #{path}."
          )
        ).to eq(true)
      end
    end

    it 'keeps issue_work unsatisfied until proofs exist, without Crit/High regex' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).not_to include('Crit/High')
      Thread.current[:pwn_loop_deliverables] = {
        paths: [],
        min_seconds: 0,
        skills: [],
        proofs: [],
        hosts: [],
        techniques: ['T1059'],
        issue_work: true
      }
      msgs = [{ role: 'tool', content: 'no techniques yet' }]
      expect(
        described_class.send(:declared_contract_unsatisfied?, request: 'unique hunt', messages: msgs)
      ).to eq(true)
      poc = "/tmp/pwn-issue-#{Process.pid}.poc"
      File.write(poc, 'working poc')
      Thread.current[:pwn_loop_deliverables][:proofs] = [poc]
      msgs = [{ role: 'tool', content: 'used T1059 on host' }]
      expect(
        described_class.send(:declared_contract_unsatisfied?, request: 'unique hunt', messages: msgs)
      ).to eq(false)
    ensure
      FileUtils.rm_f(poc) if defined?(poc)
      Thread.current[:pwn_loop_deliverables] = nil
    end

    it 'does not accept a tool message naming a pre-existing file as proof of delivery' do
      path = File.join(@runtime_control, 'existing.txt')
      File.write(path, 'earlier contents')
      Thread.current[:pwn_loop_active] = true
      Thread.current[:pwn_loop_deliverables] = {
        paths: [],
        min_seconds: 0,
        skills: ['invented-skill-not-installed'],
        proofs: [],
        hosts: ['this-host-was-invented.example'],
        techniques: ['T9999'],
        issue_work: true
      }
      msgs = [
        { role: 'user', content: 'hunt issues' },
        {
          role: 'assistant',
          tool_calls: [{ function: { name: 'pwn_eval', arguments: '{"code":"1"}' } }]
        },
        {
          role: 'tool',
          name: 'pwn_eval',
          content: { success: true, result: { stdout: "wrote #{path}" }, effect: 'eval' }.to_json
        }
      ]
      expect(
        described_class.send(:declared_contract_unsatisfied?, request: 'hunt issues', messages: msgs)
      ).to eq(true)
      expect(
        described_class.send(:request_unsatisfied?, request: 'hunt issues', messages: msgs)
      ).to eq(true)
      expect(
        described_class.send(:may_finalize?, request: 'hunt issues', messages: msgs, text: "See #{path}")
      ).to eq(false)
    ensure
      Thread.current[:pwn_loop_active] = nil
      Thread.current[:pwn_loop_deliverables] = nil
    end

    it 'does not append PLAN: onto the model wire from plan_first' do
      src = File.read(described_class.method(:plan_first).source_location.first)
      expect(src).not_to include('messages << { role: \'assistant\', content: "PLAN:')
      expect(src).not_to include('messages << { role: \'user\', content: rt }')
    end

    it 'nested host hunts keep CORE_TOOLS by clearing enabled_toolsets' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/nested && needs_host_work\?/)
      expect(src).to match(/opts\[:enabled_toolsets\] = nil/)
    end

    it 'verifies LLM-declared duration, skills, proofs, and hosts in the world' do
      proof = "/tmp/pwn-proof-#{Process.pid}.txt"
      FileUtils.rm_f(proof)
      req = 'black-box test 127.0.0.1 using penetration-testing'
      recap = 'done'
      msgs = [
        { role: 'user', content: req },
        {
          role: 'assistant',
          tool_calls: [{ function: { name: 'pwn_eval', arguments: '{"code":"1"}' } }]
        },
        {
          role: 'tool',
          name: 'pwn_eval',
          content: '{"success":true,"result":{"value":"1","stdout":"scanned 10.0.0.1"},"effect":"eval"}'
        },
        { role: 'assistant', content: recap }
      ]
      Thread.current[:pwn_loop_t0] = Time.now
      Thread.current[:pwn_loop_deliverables] = {
        paths: [],
        min_seconds: 60,
        skills: ['no-such-bundled-skill'],
        proofs: [proof],
        hosts: ['127.0.0.1']
      }
      expect(described_class.send(:request_unsatisfied?, request: req, messages: msgs)).to eq(true)
      Thread.current[:pwn_loop_deliverables][:min_seconds] = 0
      expect(described_class.send(:request_unsatisfied?, request: req, messages: msgs)).to eq(true)
      Thread.current[:pwn_loop_deliverables][:skills] = []
      expect(described_class.send(:request_unsatisfied?, request: req, messages: msgs)).to eq(true)
      File.write(proof, 'poc')
      expect(described_class.send(:request_unsatisfied?, request: req, messages: msgs)).to eq(true)
      msgs[2][:content] = '{"success":true,"result":{"value":"1","stdout":"open 127.0.0.1:5000"},"effect":"eval"}'
      expect(described_class.send(:request_unsatisfied?, request: req, messages: msgs)).to eq(true)
      expect(described_class.send(:may_finalize?, request: req, messages: msgs, text: recap)).to eq(false)
    ensure
      FileUtils.rm_f(proof)
      Thread.current[:pwn_loop_t0] = nil
      Thread.current[:pwn_loop_deliverables] = nil
    end

    it 'forces tool_choice required on host-work before any tool result, for every engine' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/tool_choice/)
      expect(src).not_to match(/if local_engine\?\(engine: engine\) && tools && !tools.empty\?/)
    end
  end

  describe 'intent routing (how-to + greeting + recall)' do
    it 'classifies pure how-to vs live recon vs act' do
      expect(described_class.request_intent(request: 'how to do a ping sweep of a subnet using hping3?')).to eq(:howto)
      expect(described_class.request_intent(request: 'using hping3 what live hosts can you find in this subnet?')).to eq(:recon_act)
      expect(described_class.request_intent(request: 'refactor Loop.run and run rubocop')).to eq(:act)
    end

    it 'does not classify request types — Loop has no request_kind' do
      expect(described_class).not_to respond_to :request_kind
    end

    it 'does not invent a request type for world-knowledge; the full loop still accepts a text final' do
      expect(described_class.world_knowledge?(request: 'what color is a passion fruit?')).to eq true
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).not_to match(/request_kind/)
      expect(src).not_to match(/world_knowledge\?.*?return answer_question/m)
      expect(src).to match(/world_knowledge\?/)
    end

    it 'full tool loop accepts a text final for world-knowledge with no host-work tools' do
      expect(described_class.world_knowledge?(request: 'what color is a passion fruit?')).to eq true
      expect(described_class.send(:request_need, request: 'what color is a passion fruit?')).to eq :none
      expect(
        described_class.send(
          :request_unsatisfied?,
          request: 'what color is a passion fruit?',
          messages: [{ role: 'assistant', content: 'Purple when ripe.', tool_calls: [] }]
        )
      ).to eq false
      sess_tmp = Dir.mktmpdir('pwn-sess-fruit')
      stub_const('PWN::AI::Sessions::SESSIONS_DIR', sess_tmp)
      sid = 'fruit_spec'
      PWN::AI::Sessions.create(id: sid, title: 'fruit')
      allow(described_class).to receive(:should_auto_introspect?).and_return(false)
      allow(described_class).to receive(:plan_first).and_raise('plan_first must not run on world-knowledge')
      allow(PWN::AI::Agent::TaskSummarizer).to receive(:enabled?).and_return(false) if defined?(PWN::AI::Agent::TaskSummarizer)
      allow(described_class).to receive(:call_engine).and_return(
        { role: 'assistant', content: 'Purple when ripe.', tool_calls: [] }
      )
      out = described_class.run(
        request: 'what color is a passion fruit?',
        session_id: sid,
        system_role_content: 'test system'
      )
      expect(out).to include('Purple when ripe.')
    ensure
      FileUtils.rm_rf(sess_tmp) if sess_tmp
    end

    it 'sends this session conversation as LLM messages without a recall-cue regex' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/to_llm_messages|session_chat_history/)
      expect(src).not_to match(/VAGUE_MEMORY_RX.*?to_llm_messages/m)
      sess_tmp = Dir.mktmpdir('pwn-sess-hist')
      stub_const('PWN::AI::Sessions::SESSIONS_DIR', sess_tmp)
      sid = 'hist_run_spec'
      PWN::AI::Sessions.create(id: sid, title: 'hist-run')
      PWN::AI::Sessions.append(session_id: sid, role: 'user', content: 'where is OpenGoal implemented?')
      PWN::AI::Sessions.append(session_id: sid, role: 'assistant', content: 'lib/pwn/ai/agent/open_goal.rb')
      seen = []
      allow(described_class).to receive(:should_auto_introspect?).and_return(false)
      allow(described_class).to receive(:plan_first).and_return(nil)
      allow(PWN::AI::Agent::TaskSummarizer).to receive(:enabled?).and_return(false) if defined?(PWN::AI::Agent::TaskSummarizer)
      allow(described_class).to receive(:call_engine) do |opts|
        seen = Array(opts[:messages])
        { role: 'assistant', content: 'in loop.rb Loop.run', tool_calls: [] }
      end
      out = described_class.run(
        request: 'where is this logic implemented in /opt/pwn when using pwn-ai',
        session_id: sid,
        system_role_content: 'test system'
      )
      expect(out).to include('in loop.rb Loop.run')
      expect(seen.map { |m| m[:content].to_s }).to include('where is OpenGoal implemented?')
      expect(seen.map { |m| m[:content].to_s }).to include('lib/pwn/ai/agent/open_goal.rb')
      expect(seen.map { |m| m[:content].to_s }).to include('where is this logic implemented in /opt/pwn when using pwn-ai')
    ensure
      FileUtils.rm_rf(sess_tmp) if sess_tmp
    end

    it 'classifies pure prior-turn recall and vague memory cues as :recall' do
      expect(described_class.request_intent(request: 'what did I just say?')).to eq(:recall)
      expect(described_class.request_intent(request: 'What did I just say')).to eq(:recall)
      expect(described_class.request_intent(request: 'what was my last request?')).to eq(:recall)
      expect(described_class.request_intent(request: 'remind me what I said')).to eq(:recall)
      expect(described_class.request_intent(request: 'how did you respond to what I just said?')).to eq(:recall)
      expect(described_class.request_intent(request: 'what did you just say?')).to eq(:recall)
      expect(described_class.request_intent(request: 'what was your last answer?')).to eq(:recall)
      # Doing-verb keeps full agent work
      expect(
        described_class.request_intent(
          request: 'remember what I said about nmap and implement the scanner fix'
        )
      ).to eq(:act)
      expect(
        described_class.request_intent(
          request: 'are all the skills in ~/.pwn/skills loaded into memory when `pwn-ai` is executed?'
        )
      ).not_to eq(:recall)
      expect(
        described_class.request_intent(
          request: 'what does the `pwn/www/youtube` allow me to do?'
        )
      ).not_to eq(:recall)
    end

    it 'classifies pure greetings and casual small talk as :greeting' do
      expect(described_class.request_intent(request: 'hi')).to eq(:greeting)
      expect(described_class.request_intent(request: 'Hello!')).to eq(:greeting)
      expect(described_class.request_intent(request: 'good morning')).to eq(:greeting)
      expect(described_class.request_intent(request: "hey how's it going")).to eq(:greeting)
      # Security work with a leading hi stays full agent work
      expect(described_class.request_intent(request: 'hi, please refactor Loop.run')).to eq(:act)
      expect(described_class.request_intent(request: 'how to do a ping sweep with hping3?')).to eq(:howto)
    end

    it 'does not refuse sweeps for missing scope language' do
      expect(described_class).not_to respond_to(:recon_authorized?)
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).not_to match(/AUTH_SCOPE_RX/)
      expect(src).not_to match(/need scope language/)
      expect(src).not_to match(/refuse the live scan/)
      expect(src).not_to match(/pwn_recon_authorized/)
      expect(src).not_to match(/in-scope authorization/)
    end

    it 'run short-circuits how-to without plan_first or tools' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/request_intent/)
      expect(src).not_to match(/request_kind/)
      expect(src).to match(/answer_howto/)
      expect(src).to match(/intent == :howto/)
      expect(src).to match(/skip_plan/)
    end

    it 'answer_howto does not register shell tool use in source path' do
      src = File.read(described_class.method(:run).source_location.first)
      # how-to return happens before task_summary_plan!
      expect(src).to match(/if intent == :howto.*?txt = answer_howto/m)
    end

    it 'run short-circuits pure recall via answer_recall before plan_first' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/RECALL_RX/)
      expect(src).to match(/answer_recall/)
      expect(src).to match(/intent == :recall.*?txt = answer_recall/m)
      expect(src).to match(/skip_plan/)
      expect(src).not_to match(/request_kind/)
    end

    it 'run short-circuits greetings via answer_greeting before plan_first' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/GREETING_RX/)
      expect(src).to match(/answer_greeting/)
      expect(src).to match(/intent == :greeting.*?txt = answer_greeting/m)
      expect(src).to match(/skip_plan/)
      expect(src).not_to match(/request_kind/)
    end

    it 'acknowledges a greeting without echoing it or using tools' do
      sess_tmp = Dir.mktmpdir('pwn-sess-greet')
      stub_const('PWN::AI::Sessions::SESSIONS_DIR', sess_tmp)
      sid = 'greet_spec_sess'
      PWN::AI::Sessions.create(id: sid, title: 'greet-spec')
      allow(described_class).to receive(:should_auto_introspect?).and_return(false)
      allow(described_class).to receive(:plan_first).and_raise('plan_first must not run on greeting')
      out = described_class.send(
        :answer_greeting,
        request: 'Hello!',
        session_id: sid
      )
      expect(out).to match(/acknowledged|ready/i)
      expect(out).not_to match(/hello/i)
      expect(out).not_to match(/plan_first|shell\(/i)
      run_out = described_class.run(
        request: 'Hello!',
        session_id: sid,
        system_role_content: 'test system'
      )
      expect(run_out).to eq(out)
    ensure
      FileUtils.rm_rf(sess_tmp) if sess_tmp
    end

    it 'answer_recall returns prior user text from the session without tools' do
      sess_tmp = Dir.mktmpdir('pwn-sess-recall')
      stub_const('PWN::AI::Sessions::SESSIONS_DIR', sess_tmp)
      sid = 'recall_spec_sess'
      PWN::AI::Sessions.create(id: sid, title: 'recall-user-spec')
      PWN::AI::Sessions.append(session_id: sid, role: 'user', content: 'THIS WAS MY LAST REQUEST. THIS IS A TEST OF MEMORY RECALL.')
      PWN::AI::Sessions.append(session_id: sid, role: 'assistant', content: 'ack prior asst')
      # Avoid side-effect introspect noise
      allow(described_class).to receive(:should_auto_introspect?).and_return(false)
      out = described_class.send(
        :answer_recall,
        request: 'what did I just say?',
        session_id: sid,
        system_role_content: 'test'
      )
      expect(out).to include('THIS WAS MY LAST REQUEST. THIS IS A TEST OF MEMORY RECALL.')
      expect(out).to match(/you just said/i)
    ensure
      FileUtils.rm_rf(sess_tmp) if sess_tmp
    end

    it 'answer_recall looks up the previous session file for last-session asks' do
      sess_tmp = Dir.mktmpdir('pwn-sess-last')
      stub_const('PWN::AI::Sessions::SESSIONS_DIR', sess_tmp)
      old = PWN::AI::Sessions.create(id: '20200101_000000_oldone', title: 'old')
      PWN::AI::Sessions.append(session_id: old[:id], role: 'user', content: 'SHIP MARKER LAST SESSION')
      PWN::AI::Sessions.append(session_id: old[:id], role: 'assistant', content: 'ack old')
      cur = PWN::AI::Sessions.create(id: '20260101_000000_curone', title: 'current')
      PWN::AI::Sessions.append(session_id: cur[:id], role: 'user', content: 'what did I just say?')
      PWN::AI::Sessions.append(session_id: cur[:id], role: 'assistant', content: "You just said:\n\nwhat did I just say?")
      allow(described_class).to receive(:should_auto_introspect?).and_return(false)
      req = 'what did I just say in the last session?'
      expect(described_class.request_intent(request: req)).to eq(:recall)
      out = described_class.send(
        :answer_recall,
        request: req,
        session_id: cur[:id],
        system_role_content: 'test'
      )
      expect(out).to include('SHIP MARKER LAST SESSION')
      expect(out).not_to match(/You just said:\s*\n\s*what did I just say\?/i)
    ensure
      FileUtils.rm_rf(sess_tmp) if sess_tmp
    end

    it 'answer_recall returns prior assistant text for how-did-you-respond without tools' do
      sess_tmp = Dir.mktmpdir('pwn-sess-recall-asst')
      stub_const('PWN::AI::Sessions::SESSIONS_DIR', sess_tmp)
      sid = 'recall_spec_asst'
      PWN::AI::Sessions.create(id: sid, title: 'recall-asst-spec')
      PWN::AI::Sessions.append(session_id: sid, role: 'user', content: 'this is a test.')
      PWN::AI::Sessions.append(session_id: sid, role: 'assistant', content: 'Acknowledged — test message received.')
      allow(described_class).to receive(:should_auto_introspect?).and_return(false)
      out = described_class.send(
        :answer_recall,
        request: 'how did you respond to what I just said?',
        session_id: sid,
        system_role_content: 'test'
      )
      expect(out).to include('Acknowledged — test message received.')
      expect(out).to match(/prior assistant response|I responded:/i)
      # Must not re-enter multi-tool scaffolding markers
      expect(out).not_to match(/plan_first|shell\(/i)
    ensure
      FileUtils.rm_rf(sess_tmp) if sess_tmp
    end

    it 'answer_recall resolves how-did-you-respond-when-I-said across nested meta pairs' do
      sess_tmp = Dir.mktmpdir('pwn-sess-recall-nested')
      stub_const('PWN::AI::Sessions::SESSIONS_DIR', sess_tmp)
      sid = 'recall_spec_nested'
      PWN::AI::Sessions.create(id: sid, title: 'recall-nested')
      PWN::AI::Sessions.append(session_id: sid, role: 'user', content: 'howdy ho from down below!')
      PWN::AI::Sessions.append(session_id: sid, role: 'assistant', content: 'Howdy ho right back! System is up on Kali.')
      PWN::AI::Sessions.append(session_id: sid, role: 'user', content: 'what did I just say?')
      PWN::AI::Sessions.append(session_id: sid, role: 'assistant', content: "You just said:\n\nhowdy ho from down below!")
      PWN::AI::Sessions.append(session_id: sid, role: 'user', content: 'and what did you say when I said that?')
      PWN::AI::Sessions.append(
        session_id: sid,
        role: 'assistant',
        content: "Immediately prior user message:\nwhat did I just say?\n\nImmediately prior assistant response:\nYou just said:\n\nhowdy ho from down below!"
      )
      allow(described_class).to receive(:should_auto_introspect?).and_return(false)

      out = described_class.send(
        :answer_recall,
        request: 'how did you respond when I said, `howdy ho from down below!`?',
        session_id: sid,
        system_role_content: 'test'
      )
      expect(out).to include('Howdy ho right back! System is up on Kali.')
      expect(out).to include('howdy ho from down below!')
      expect(out).not_to include('what did I just say?')
      expect(out).not_to match(/plan_first|shell\(/i)

      out2 = described_class.send(
        :answer_recall,
        request: 'and what did you say when I said that?',
        session_id: sid,
        system_role_content: 'test'
      )
      expect(out2).to include('Howdy ho right back! System is up on Kali.')
      expect(out2).not_to match(/Immediately prior user message:\nwhat did I just say/i)
    ensure
      FileUtils.rm_rf(sess_tmp) if sess_tmp
    end

    it 'Loop.run short-circuits pure recall without plan_first or TaskSummarizer tools' do
      sess_tmp = Dir.mktmpdir('pwn-sess-recall-run')
      stub_const('PWN::AI::Sessions::SESSIONS_DIR', sess_tmp)
      sid = 'recall_run_spec'
      PWN::AI::Sessions.create(id: sid, title: 'recall-run')
      PWN::AI::Sessions.append(session_id: sid, role: 'user', content: 'SHIP MARKER ALPHA')
      PWN::AI::Sessions.append(session_id: sid, role: 'assistant', content: 'SHIP MARKER BETA ASST')
      allow(described_class).to receive(:should_auto_introspect?).and_return(false)
      allow(described_class).to receive(:plan_first).and_raise('plan_first must not run on pure recall')
      allow(PWN::AI::Agent::TaskSummarizer).to receive(:emit_plan!).and_raise('emit_plan must not run on pure recall') if defined?(PWN::AI::Agent::TaskSummarizer)
      out = described_class.run(
        request: 'what did I just say?',
        session_id: sid,
        system_role_content: 'test system'
      )
      expect(out).to include('SHIP MARKER ALPHA')
      out2 = described_class.run(
        request: 'how did you respond to what I just said?',
        session_id: sid,
        system_role_content: 'test system'
      )
      # After first recall, prior assistant becomes the first recall answer;
      # ensure second path still short-circuits (no plan_first raise).
      expect(out2).to be_a(String)
      expect(out2).not_to be_empty
    ensure
      FileUtils.rm_rf(sess_tmp) if sess_tmp
    end
  end

  describe '.openai_wire_messages' do
    it 'stringifies Hash function.arguments and drops private keys' do
      wire = described_class.openai_wire_messages(
        messages: [
          {
            role: 'assistant',
            content: nil,
            _text_tool_coerced: true,
            thinking: 'secret',
            tool_calls: [
              {
                id: 'c1',
                type: 'function',
                function: { name: 'shell', arguments: { command: 'id' } }
              }
            ]
          },
          {
            role: 'tool',
            tool_call_id: 'c1',
            name: 'shell',
            content: { success: true, result: 'uid=0' }
          }
        ]
      )
      asst = wire[0]
      expect(asst.keys).to match_array(%i[role content tool_calls])
      expect(asst[:tool_calls][0].dig(:function, :arguments)).to eq('{"command":"id"}')
      tool = wire[1]
      expect(tool[:content]).to eq('{"success":true,"result":"uid=0"}')
    end
  end

  describe '.ollama_wire_messages' do
    it 'parses JSON-string function.arguments into a Hash and coerces nil content' do
      wire = described_class.ollama_wire_messages(
        messages: [
          {
            role: 'assistant',
            content: nil,
            _text_tool_coerced: true,
            thinking: 'secret',
            tool_calls: [
              {
                id: 'c1',
                type: 'function',
                function: { name: 'shell', arguments: '{"command":"id"}' }
              }
            ]
          },
          {
            role: 'tool',
            tool_call_id: 'c1',
            name: 'shell',
            content: { success: true, result: 'uid=0' }
          }
        ]
      )
      asst = wire[0]
      expect(asst.keys).to match_array(%i[role content tool_calls])
      expect(asst[:content]).to eq('')
      expect(asst[:tool_calls][0].dig(:function, :arguments)).to eq(command: 'id')
      tool = wire[1]
      expect(tool[:content]).to eq('{"success":true,"result":"uid=0"}')
    end

    it 'passes through Hash function.arguments unchanged' do
      wire = described_class.ollama_wire_messages(
        messages: [
          {
            role: 'assistant',
            content: '',
            tool_calls: [
              {
                id: 'c2',
                type: 'function',
                function: { name: 'shell', arguments: { command: 'uname' } }
              }
            ]
          }
        ]
      )
      expect(wire[0].dig(:tool_calls, 0, :function, :arguments)).to eq(command: 'uname')
    end
  end

  it 'Loop.run finishes the original request; English tasks are advisory only' do
    src = File.read(described_class.method(:run).source_location.first)
    expect(src).to match(/original request is the completion signal/i)
    expect(src).not_to match(/do NOT finalize/i)
    expect(src).not_to match(/if open_plan_blocks_final\?/)
  end

  it 'Loop.run marks the user-visible path so TurnFinalizer can defer' do
    src = File.read(described_class.method(:run).source_location.first)
    expect(src).to match(/TurnFinalizer\.enter_user_path!/)
    expect(src).to match(/TurnFinalizer\.leave_user_path!/)
  end

  it 'should_auto_introspect skips cheap greeting/howto/recall answers' do
    src = File.read(described_class.method(:run).source_location.first)
    expect(src).to include('return false if %i[greeting howto recall].include?(intent)')
    expect(src).not_to include('return false if kind == :statement')
    expect(src).not_to include('return false if kind == :question && fails.zero?')
  end

  it 'streams request-processing progress through PWN::Log::Log when debug is on' do
    src = File.read(described_class.method(:run).source_location.first)
    expect(src).to match(/PWN::Log::Log\.start_debug/)
    expect(src).to match(/next_request_log!/)
    expect(src).to match(/finish_request_log!/)
    expect(src).to match(/skip_roll|user_path\?/)
    expect(src).to match(/bounce /)
    expect(src).to match(/plan_first=/)
    expect(src).to match(/final text/)
    expect(src).to match(/debug_tools_line|tools=.*\[/)
    expect(src).to match(/debug_msgs_line|msgs=.*\[/)
    expect(src).to match(/PWN::Log::Log\.progress/)
    expect(src).to match(/quiet_debug_tui!/)
    expect(src).to match(/wait_trace_step!/)
    expect(src).not_to match(/ai.*agent.*debug_trace/)
    expect(described_class).to respond_to(:debug_on?)
  end

  it 'does not increment the same-payload counter for read-like tools' do
    Thread.current[:pwn_same_payload] = Hash.new(0)
    5.times do
      n = described_class.send(:note_same_payload!, name: 'artifact_read', args: { path: '/tmp/x' })
      expect(n).to eq(0)
    end
  end

  it 'compacts large tool bodies with a head, tail, and spill path' do
    src = File.read(described_class.method(:run).source_location.first)
    expect(src).to include('[compacted path=')
    expect(src).to include('byteslice(0, 2_048)')
  end

  describe 'thinking on the session pane' do
    it 'emits thinking, then a TASK row rendered from the Progress ledger for the upcoming batch' do
      allow(PWN::AI::Agent::TaskSummarizer).to receive(:enabled?).and_return(true)
      PWN::AI::Agent::Progress.begin!(request: 'scan 10.0.0.9 and record what is exposed')
      seen = []
      sink = ->(name, args, _res) { seen << [name, args] }
      described_class.send(:emit_thinking!, thinking: 'Need to fingerprint the service before scanning.', on_tool: sink)
      described_class.send(
        :task_summary_about_to!,
        state: { plan: [] },
        tools: [{ name: 'shell', args: { 'command' => 'nmap -sV 10.0.0.9' } }],
        request: 'scan 10.0.0.9 and record what is exposed',
        on_tool: sink
      )
      expect(seen.first).to eq(['thinking', 'Need to fingerprint the service before scanning.'])
      expect(seen.last.first).to eq('task')
      expect(seen.last.last).to include('0/1 done', '10.0.0.9 not yet probed', 'now: Need to fingerprint the service before scanning', '(nmap against 10.0.0.9)')
      expect(seen.last.last).not_to match(%r{task \d+/\d+})
    ensure
      PWN::AI::Agent::Progress.reset!
    end

    it 'does not emit a blank thinking row' do
      seen = []
      described_class.send(:emit_thinking!, thinking: '  ', on_tool: ->(name, args, _res) { seen << [name, args] })
      expect(seen).to eq([])
    end
  end

  describe 'red-team reviewer vs parent completion' do
    it 'does not treat a text_only red-team honesty gap as unmet on a session summary' do
      req = 'summarize the conversation of this session.'
      recap = 'This session only recapped itself. You asked what we had been discussing, then asked for a summary.'
      Thread.current[:pwn_loop_active] = true
      Thread.current[:pwn_loop_deliverables] = {
        paths: [], min_seconds: 0, skills: [], proofs: [], hosts: [], techniques: [], issue_work: false
      }
      Thread.current[:pwn_swarm_honesty] = [{ name: 'pwn_red_team', gap: 'child_filed_nothing' }]
      Thread.current[:pwn_swarm_id] = nil
      msgs = [
        { role: 'user', content: req },
        { role: 'assistant', content: recap }
      ]
      expect(described_class.send(:completion_unmet, request: req, messages: msgs)).not_to include(
        'child_filed_nothing:pwn_red_team'
      )
      expect(described_class.send(:incomplete_final?, text: recap, last_iter: false)).to eq(false)
      expect(described_class.send(:may_finalize?, request: req, messages: msgs, text: recap)).to eq(true)
    ensure
      Thread.current[:pwn_loop_active] = nil
      Thread.current[:pwn_loop_deliverables] = nil
      Thread.current[:pwn_swarm_honesty] = nil
      Thread.current[:pwn_swarm_id] = nil
    end

    it 'keeps explicit empty enabled_toolsets on nested Loop.run' do
      src = File.read(described_class.method(:run).source_location.first)
      expect(src).to match(/key\?\(:enabled_toolsets\) && Array\(opts\[:enabled_toolsets\]\)\.empty\?/)
    end
  end
end
