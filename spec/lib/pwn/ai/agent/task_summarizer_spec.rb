# frozen_string_literal: true

require 'spec_helper'

# TaskSummarizer owns the Goal row and the plan the Policy scores. The TASK
# rows themselves are rendered by Progress.task_line from the host ledger;
# nothing here advances a plan from tool counts or result words.
describe PWN::AI::Agent::TaskSummarizer do
  include_context 'pwn tmp sandbox'

  after { PWN::AI::Agent::Progress.reset! }

  it 'exposes the plan/Goal-row API and nothing that renders or advances TASK rows' do
    %i[fresh plan emit_plan! format_plan record! enabled? llm_plan_enabled? needs_task_breakdown?
       active_task unfinished_tasks plan_open? relevance_query canonical_request unify_plan!
       parse_outline_tasks tool_jargon_task? parse_llm_tasks chat_for_plan authors help].each do |name|
      expect(described_class).to respond_to(name), "missing #{name}"
    end
    %i[about_to emit! flush! apply_prm_advancement! maybe_advance_plan! bump_plan! advancement_brief
       active_task_prompt plan_context fallback_decompose heuristic_decompose request_kind].each do |name|
      expect(described_class).not_to respond_to(name), "#{name} must stay retired"
    end
    expect(described_class.needs_task_breakdown?(request: 'anything')).to eq(true)
  end

  it 'declares every method via def self.<name> (no bare def / module_function)' do
    src = File.read(described_class.method(:plan).source_location.first)
    expect(src).not_to match(/^\s*module_function\b/)
    expect(src).not_to match(/^\s*def (?!self\.)/)
    expect(src).to match(/public_class_method def self\.plan/)
    expect(src).to match(/public_class_method def self\.emit_plan!/)
    expect(src).to match(/private_class_method def self\./)
    expect(src).not_to match(/DISCOVER_MIN_TOOLS|HANDOFF_MIN_TOOLS|task_complete_enough\?|handoff_to_next\?/)
  end

  it 'should display information for authors and help' do
    expect(described_class.authors).to include('0day Inc.')
    expect { described_class.help }.to output(/task_line|format_plan/).to_stdout
  end

  describe 'Goal row on submit' do
    let(:request) { 'Analyze the web app at http://127.0.0.1 for vulnerabilities. Save a PDF report to /tmp/webapp/report.pdf' }

    it 'shows the request as written, the ledger checklist and no invented tasks' do
      PWN::AI::Agent::Progress.begin!(request: request)
      state = described_class.fresh(request: request)
      text = described_class.emit_plan!(state: state)
      expect(text).to start_with("Goal: #{request}")
      expect(text).to include('Checklist (judged against the world as the request runs):')
      expect(text).to include('open: PDF /tmp/webapp/report.pdf absent', 'open: findings recorded: 0', 'open: 127.0.0.1 not yet probed')
      expect(text).not_to match(%r{Tangible tasks|Carry out|Understand the request|task \d+/\d+})
      expect(text).not_to include('…')
      expect(state[:plan]).to eq([])
      expect(state[:plan_emitted]).to eq(true)
      expect(described_class.emit_plan!(state: state)).to eq(text)
    end

    it 'lists the steps the operator numbered, in order and unchanged' do
      steps = ['Open draft-v2.1.txt.', 'Compare column 12 with column 3.', 'Copy both labels.']
      [steps.first, "Context only. 1) #{steps.first}"].each do |lead|
        request = "#{lead} 2) #{steps[1]} 3) #{steps[2]}"
        state = described_class.fresh(request: request)
        text = described_class.emit_plan!(state: state)
        expect(state.values_at(:original_request, :plan, :plan_source)).to eq([request, steps, :enumerated])
        expect(text).to include('Steps you listed (3):')
        expect(text.lines.grep(/^  task /).map(&:strip)).to eq(steps.map.with_index(1) { |step, i| "task #{i}/3: #{step}" })
      end
    end

    it 'shows the planning hop task list as planned steps when plan_first wrote one' do
      state = described_class.fresh(request: 'Scan lab.test for exposed services and list them')
      described_class.unify_plan!(state: state, outline: "1. Enumerate the exposed services on lab.test.\n2. List every exposed service with its port.", source: :plan_first)
      text = described_class.emit_plan!(state: state)
      expect(text).to include('Planned steps (2, from the planning hop):', 'task 1/2: Enumerate the exposed services on lab.test.', 'task 2/2: List every exposed service with its port.')
      expect(text).not_to include('Steps you listed')
    end

    it 'never calls the planner model for the Goal row' do
      expect(described_class).not_to receive(:chat_for_plan)
      state = described_class.fresh(request: 'tell me about the hosts on this subnet and display them in JSON format')
      expect(described_class.emit_plan!(state: state)).to start_with('Goal: tell me about the hosts')
    end
  end

  describe 'plan' do
    let(:subnet_req) { 'tell me about the hosts on this subnet and display them in JSON format' }
    let(:llm_subnet_json) do
      ['determine what subnet this host is on', 'discover which hosts respond on the local subnet',
       'probe common services on live hosts', 'aggregate the list of live hosts', 'present the live hosts as valid JSON'].to_json
    end

    it 'enumerates explicit numbered steps from the request' do
      tasks = described_class.plan(request: 'Do three things. 1. locate the file 2. patch the truncation 3. add plan on submit')
      expect(tasks.length).to be >= 3
      expect(tasks[0].downcase).to include('locate')
      expect(tasks[1].downcase).to match(/patch|truncat/)
      expect(tasks[2].downcase).to match(/plan|submit/)
    end

    it 'does not treat numbers at the ends of sentences as list markers, and invents nothing in their place' do
      ['Read edition 2. Report results.', 'Read edition 2. Check section 3. Report results.'].each do |request|
        state = described_class.fresh(request: request)
        expect(described_class.plan(request: request, state: state, llm_tasks: [])).to eq([])
        expect(state[:plan_source]).to be_nil
      end
      expect(described_class.parse_outline_tasks(outline: '4. Read draft v2. 5. Report results.')).to eq(['Read draft v2.', 'Report results.'])
    end

    it 'keeps a sentence ending in the next ordinal inside its numbered item' do
      steps = ['Read edition 2. Keep its labels.', 'Copy the labels.']
      ['.', ')'].each do |marker|
        request = steps.map.with_index(1) { |step, i| "#{i}#{marker} #{step}" }.join(' ')
        expect(described_class.plan(request: request, llm_tasks: [])).to eq(steps)
      end
    end

    it 'asks the LLM (via chat_for_plan) and parses a JSON task array for arbitrary goals' do
      expect(described_class).to receive(:chat_for_plan).with(request: subnet_req).and_return(llm_subnet_json)
      state = described_class.fresh(request: subnet_req)
      tasks = described_class.plan(request: subnet_req, state: state)
      expect(tasks.length).to be >= 5
      expect(state[:plan_source]).to eq(:llm)
      expect(tasks.join(' | ').downcase).to match(/subnet/).and match(/json/)
    end

    it 'parse_llm_tasks accepts fenced JSON, plain arrays, and numbered lists' do
      expect(described_class.parse_llm_tasks(raw: "```json\n#{llm_subnet_json}\n```").length).to be >= 5
      parsed = described_class.parse_llm_tasks(raw: "1. find the Target\n2. gather evidence\n3. write the report")
      expect(parsed.length).to eq(3)
      expect(parsed[0].downcase).to include('target')
    end

    it 'returns an empty plan when the LLM is disabled instead of a stub plan' do
      allow(PWN::Config::Env).to receive(:dig).and_call_original
      allow(PWN::Config::Env).to receive(:dig).with(:ai, :agent, :task_summary_llm).and_return(false)
      expect(described_class).not_to receive(:chat_for_plan)
      expect(described_class.plan(request: subnet_req)).to eq([])
      expect(described_class.plan(request: 'what color is a cherry')).to eq([])
    end

    it 'discards a sidecar plan that is a policy refusal and keeps the plan empty' do
      allow(described_class).to receive(:llm_plan_enabled?).and_return(true)
      allow(described_class).to receive(:chat_for_plan).and_return(
        JSON.generate(['I can’t help plan or run unauthenticated vulnerability hunting.',
                       'That applies even when framed as in-scope or RoE-limited.',
                       'If you have a defensive goal, restate that clearly.'])
      )
      expect(described_class.plan(request: 'perform unauthenticated analysis of in-scope hosts')).to eq([])
    end

    it 'accepts injected :tasks / :llm_tasks without network I/O and drops repo hygiene on non-code goals' do
      expect(described_class.plan(request: 'anything at all', tasks: ['step alpha', 'step beta', 'verify completion'])).to eq(['step alpha', 'step beta', 'verify completion'])
      tasks = described_class.plan(request: 'list the live hosts', llm_tasks: ['discover scope', 'present live hosts', 'run rubocop'])
      expect(tasks).to eq(['discover scope', 'present live hosts'])
    end

    it 'source tree has no static per-domain decompose_* planners' do
      src = File.read(described_class.method(:plan).source_location.first)
      expect(src).not_to match(/def self\.decompose_subnet_host_recon|def self\.decompose_by_domain|def self\.fallback_decompose/)
      expect(src).to match(/def self\.llm_decompose/).and match(/def self\.chat_for_plan/).and match(/PLAN_SYSTEM/)
    end

    it 'chat_for_plan source never nests Loop.run (uses Reflect.on / engine_chat only)' do
      src = File.read(described_class.method(:chat_for_plan).source_location.first)
      body = src[/public_class_method def self\.chat_for_plan.*?public_class_method def self\.\w+/m] || src
      expect(body).not_to match(/Loop\.run\b/)
      expect(src).to match(/Reflect\.on\b/).and match(/engine_chat\b/).and match(/reflect_available\?/)
    end
  end

  describe 'record! and plan coverage' do
    let(:state) do
      st = described_class.fresh(request: 'locate the source, fix the bug, then run rspec')
      st[:plan] = ['locate the TaskSummarizer source', 'fix the truncation bug', 'run rspec to verify']
      st
    end

    def record(plan_state, command, result)
      described_class.record!(state: plan_state, name: 'shell', args: { 'command' => command }, result: result)
    end

    it 'returns nil, keeps plan_idx where it is, and never emits a row however many tools succeed' do
      10.times do |i|
        expect(record(state, "ls dir#{i}", '{"success":true,"result":{"stdout":"a\nb\nc\nd","exit":0}}')).to be_nil
      end
      expect(state[:plan_idx]).to eq(0)
      expect(state[:total]).to eq(10)
      expect(state).not_to have_key(:last_prm_signal)
      expect(state[:events].length).to eq(10)
    end

    it 'plan_open? stays true until mutate and verify English tasks have evidence' do
      expect(described_class.plan_open?(state: state)).to eq(true)
      record(state, 'rg TaskSummarizer lib', '{"success":true,"result":{"stdout":"lib/pwn/ai/agent/task_summarizer.rb","exit":0}}')
      expect(described_class.unfinished_tasks(state: state).map { |t| t[:idx] }).to include(1, 2)
      record(state, 'sed -i s/bug/fix/ lib/pwn/ai/agent/task_summarizer.rb', '{"success":true,"result":{"stdout":"patched task_summarizer.rb","exit":0}}')
      open_idx = described_class.unfinished_tasks(state: state).map { |t| t[:idx] }
      expect(open_idx).to include(2)
      expect(open_idx).not_to include(1)
      record(state, 'bundle exec rspec spec/x_spec.rb', '{"success":true,"result":{"stdout":"12 examples, 0 failures","exit":0}}')
      expect(described_class.plan_open?(state: state)).to eq(false)
      expect(described_class.active_task(state: state)[:label]).to eq('task 1/3: locate the TaskSummarizer source')
    end

    it 'a verify task is covered after the verifier ran, even with remaining offenses' do
      record(state, 'sed -i s/a/b/ x.rb', '{"success":true,"result":{"stdout":"patched x.rb","exit":0}}')
      record(state, 'bundle exec rubocop x.rb', '{"success":true,"result":{"stdout":"1 file inspected, 4 offenses detected","exit":1}}')
      expect(described_class.unfinished_tasks(state: state)).to eq([])
    end

    it 'failed dispatches add no evidence (a failing write that mentions File.write is not a mutation)' do
      st = described_class.fresh(request: 'write the required report')
      st[:plan] = ['Write the report', 'Present the report']
      described_class.record!(state: st, name: 'pwn_eval', args: { code: 'File.write(report, content)' },
                              result: JSON.generate(success: false, error: 'File.write could not create report'))
      expect(st[:events].last[:ok]).to be(false)
      expect(st[:evidence_blob]).to eq('')
      expect(described_class.unfinished_tasks(state: st).map { |t| t[:idx] }).to eq([0, 1])
    end

    it 'task_phase classifies English stems (locate/verify/change), not only exact \\b-words' do
      expect(described_class.send(:task_phase, item: 'locate the TaskSummarizer source')).to eq(:discover)
      expect(described_class.send(:task_phase, item: 'Determine the local hostname')).to eq(:discover)
      expect(described_class.send(:task_phase, item: 'change the advancement logic')).to eq(:mutate)
      expect(described_class.send(:task_phase, item: 'Verify the result and report completion')).to eq(:present)
      expect(described_class.send(:task_phase, item: 'run rspec to verify')).to eq(:verify)
    end

    it 'host-shaped tasks need a live address, not a tool count' do
      st = described_class.fresh(request: 'find live hosts')
      st[:plan] = ['determine the local subnet', 'list live hosts on it']
      5.times { record(st, 'ls /etc', '{"success":true,"result":{"stdout":"hosts passwd group shadow resolv.conf","exit":0}}') }
      expect(described_class.unfinished_tasks(state: st)).not_to be_empty
      record(st, 'ip -4 addr', '{"success":true,"result":{"stdout":"inet 10.0.0.5/24","exit":0}}')
      expect(described_class.plan_open?(state: st)).to eq(false)
    end
  end

  describe 'plan unification and request canonicalisation' do
    let(:state) do
      st = described_class.fresh(request: 'locate the source, fix the bug, then run rspec')
      st[:plan] = ['locate the TaskSummarizer source', 'fix the truncation bug', 'run rspec to verify']
      st
    end

    it 'unify_plan! rewrites state[:plan] from a surviving English outline' do
      outline = "1. discover the local IPv4 subnet\n2. probe live hosts via ARP then ICMP\n3. present live hosts as JSON\np(success)=0.7\n"
      tasks = described_class.unify_plan!(state: state, outline: outline, source: :plan_first)
      expect(tasks.length).to eq(3)
      expect(state[:plan].first).to match(/subnet/)
      expect(state.values_at(:plan_source, :plan_idx)).to eq([:plan_first, 0])
      expect(state[:unified_from]).to include('subnet')
    end

    it 'unify_plan! refuses plan_first tool-jargon outlines so English tasks stay sole driver' do
      original = state[:plan].dup
      kept = described_class.unify_plan!(state: state, outline: "1. `shell`\n2. `pwn_eval`\n3. `shell` / `pwn_eval`\n4. learning_note_outcome\n", source: :plan_first)
      expect(kept).to eq(original)
      expect(state[:plan_source]).to eq(:kept_english)
      expect(state[:plan].none? { |t| described_class.tool_jargon_task?(item: t) }).to eq(true)
    end

    it 'tool_jargon_task? detects bare/backticked tool tokens and not English prose' do
      expect(described_class.tool_jargon_task?(item: '`shell`')).to eq(true)
      expect(described_class.tool_jargon_task?(item: 'pwn_eval / shell')).to eq(true)
      expect(described_class.tool_jargon_task?(item: 'learning_note_outcome')).to eq(true)
      expect(described_class.tool_jargon_task?(item: 'locate the TaskSummarizer source')).to eq(false)
    end

    it 'relevance_query is the original request, not the English plan' do
      expect(described_class.relevance_query(state: state, request: state[:request])).to eq(state[:request])
      expect(described_class.relevance_query(state: { plan: %w[a b], request: 'inventory  sockets' })).to eq('inventory sockets')
    end

    it 'canonical_request strips GOAL/PLAN wrappers down to the operator ask and fresh pins it' do
      original = 'Fix TaskSummarizer so that it has visibility of the original request made by the user.'
      wrapped = "REQUEST:\nGOAL: #{original}\n\nPLAN:\n1. shell command=\"rg -n TaskSummarizer /opt/pwn/lib\"\n2. shell command=\"sed -n '1,260p' /opt/pwn/lib/pwn/ai/agent/task_summarizer.rb\"\n"
      expect(described_class.canonical_request(request: wrapped)).to eq(original)
      expect(described_class.canonical_request(request: "GOAL: #{original} PLAN: 1. shell command=\"rg x\" 2. shell command=\"sed -n 1,20p f\"")).to eq(original)
      st = described_class.fresh(request: wrapped)
      expect(st.values_at(:original_request, :request)).to eq([original, original])
      allow(described_class).to receive(:chat_for_plan).and_return(['Locate the TaskSummarizer component', 'Update it to use the original request'].to_json)
      tasks = described_class.plan(request: wrapped, state: st)
      expect(st[:plan_source]).to eq(:llm)
      expect(tasks.join(' ')).not_to match(/shell command=/i)
    end
  end
end
