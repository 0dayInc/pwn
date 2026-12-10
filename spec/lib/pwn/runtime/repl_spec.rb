# frozen_string_literal: true

require 'spec_helper'
require 'rest-client'

describe PWN::Runtime::REPL do # rubocop:disable Metrics/BlockLength
  it 'sends a plain REPL chat to the selected provider and retains the reply' do
    stub_const('PWN::Config::Env', { ai: { active: :grok, providers: { grok: { key: 'fixture-key', model: 'fixture-model' } } } })
    pry = double('pry', config: Pry::Config.new)
    pry.config.pwn_ai_agent = false
    reply = { role: 'assistant', content: 'Hello from chat.' }
    expect(RestClient::Request).to receive(:execute).once do |request|
      expect(JSON.parse(request.fetch(:payload)).fetch('messages').last).to eq('role' => 'user', 'content' => 'Hello')
      JSON.generate(choices: [{ message: reply }])
    end
    result = described_class.pwn_ai_run_legacy_child(pry: pry, request: 'Hello', original_request: 'Hello')
    expect(result[:engine]).to eq(:grok)
    expect(result.dig(:response_history, :choices).last).to eq(reply)
  end

  describe 'reasoning selection' do
    include_context 'pwn tmp sandbox'

    it 'persists system role before updating Env and preserves unrelated vault fields' do
      previous_driver_opts = PWN::Config::Env[:driver_opts]
      path = File.join(@tmp, 'role.yaml')
      key = Base64.strict_encode64('k' * 32)
      iv = Base64.strict_encode64('i' * 16)
      original = { ai: { active: 'openai', providers: { openai: { model: 'old', system_role_content: 'original', key: 'fixture' }, ollama: { model: 'keep' } } }, unrelated: 'keep' }
      PWN::Config::Env[:ai] = Marshal.load(Marshal.dump(original[:ai]))
      File.write(path, YAML.dump(original))
      File.write("#{path}.decryptor", YAML.dump(key: key, iv: iv))
      PWN::Vault.encrypt(file: path, key: key, iv: iv)
      PWN::Config::Env[:driver_opts] = { pwn_env_path: path, pwn_dec_path: "#{path}.decryptor" }
      expect(PWN::Vault).not_to receive(:decrypt)
      allow(File).to receive(:write).and_wrap_original do |method, target, bytes, *args|
        expect(bytes.to_s).not_to include('new role')
        method.call(target, bytes, *args)
      end
      expect(described_class.pwn_ai_apply_system_role(engine: 'openai', content: "new role\nsecond line")).to eq(:saved)
      RSpec::Mocks.space.proxy_for(PWN::Vault).reset
      RSpec::Mocks.space.proxy_for(File).reset
      expect(PWN::Config::Env.dig(:ai, :providers, :openai, :system_role_content)).to eq("new role\nsecond line")
      expect(File.read(path)).not_to include('new role')
      PWN::Vault.decrypt(file: path, key: key, iv: iv)
      original[:ai][:providers][:openai][:system_role_content] = "new role\nsecond line"
      expect(YAML.load_file(path, symbolize_names: true)).to eq(original)
      PWN::Vault.encrypt(file: path, key: key, iv: iv)
      expect(described_class.pwn_ai_apply_system_role(engine: 'openai', content: '')).to eq(:saved)
      original[:ai][:providers][:openai][:system_role_content] = ''
      expect(PWN::Vault.dump(file: path, key: key, iv: iv)).to eq(original)
    ensure
      PWN::Config::Env[:driver_opts] = previous_driver_opts
    end

    it 'leaves ciphertext and Env untouched when role encryption fails' do
      previous_driver_opts = PWN::Config::Env[:driver_opts]
      path = File.join(@tmp, 'role.yaml')
      key = Base64.strict_encode64('k' * 32)
      iv = Base64.strict_encode64('i' * 16)
      PWN::Config::Env[:ai] = { active: 'openai', providers: { openai: { model: 'old', system_role_content: 'original' } } }
      File.write(path, YAML.dump(ai: PWN::Config::Env[:ai]))
      File.write("#{path}.decryptor", YAML.dump(key: key, iv: iv))
      PWN::Vault.encrypt(file: path, key: key, iv: iv)
      ciphertext = File.binread(path)
      PWN::Config::Env[:driver_opts] = { pwn_env_path: path, pwn_dec_path: "#{path}.decryptor" }
      allow(OpenSSL::Cipher).to receive(:new).and_wrap_original do |method, *args|
        cipher = method.call(*args)
        allow(cipher).to receive(:encrypt).and_raise(IOError, 'fixture encryption failure')
        cipher
      end
      expect { described_class.pwn_ai_apply_system_role(engine: 'openai', content: 'unsaved') }.to raise_error(/not saved/)
      expect(PWN::Config::Env.dig(:ai, :providers, :openai, :system_role_content)).to eq('original')
      expect(File.binread(path)).to eq(ciphertext)
      expect(Dir.glob(File.join(@tmp, '.pwn-ai-selection*'))).to be_empty
    ensure
      PWN::Config::Env[:driver_opts] = previous_driver_opts
    end

    it 'leaves no plaintext staging bytes when killed at encryption startup' do
      previous_driver_opts = PWN::Config::Env[:driver_opts]
      path = File.join(@tmp, 'kill-model.yaml')
      key = Base64.strict_encode64('k' * 32)
      iv = Base64.strict_encode64('i' * 16)
      File.write(path, YAML.dump(ai: { active: 'openai' }, fixture: 'PRIVATE_FIXTURE_SENTINEL'))
      File.write("#{path}.decryptor", YAML.dump(key: key, iv: iv))
      PWN::Vault.encrypt(file: path, key: key, iv: iv)
      ciphertext = File.binread(path)
      PWN::Config::Env[:driver_opts] = { pwn_env_path: path }
      reader, writer = IO.pipe
      pid = fork do
        reader.close
        allow(OpenSSL::Cipher).to receive(:new).and_wrap_original do |method, *args|
          cipher = method.call(*args)
          allow(cipher).to receive(:encrypt) do
            writer.write('ready')
            sleep 60
          end
          cipher
        end
        described_class.persist_ai_selection(engine: 'openai', model: 'offline')
        exit! 1
      end
      writer.close
      Timeout.timeout(5) { expect(reader.read(5)).to eq('ready') }
      Process.kill('KILL', pid)
      Process.wait(pid)
      pid = nil
      expect(File.binread(path)).to eq(ciphertext)
      # Shared Vault.update encrypts before allocating a ciphertext-only stage.
      stages = Dir.glob(File.join(@tmp, '{.pwn-ai-selection*,.pwn-vault-*}'))
      expect(stages).to be_empty
    ensure
      Process.kill('KILL', pid) if pid
      Process.wait(pid) if pid
      reader&.close
      writer&.close unless writer&.closed?
      PWN::Config::Env[:driver_opts] = previous_driver_opts
    end

    it 'rejects role saves without a decryptor or after switching the active engine' do
      previous_driver_opts = PWN::Config::Env[:driver_opts]
      PWN::Config::Env[:driver_opts] = { pwn_env_path: File.join(@tmp, 'missing.yaml'), pwn_dec_path: File.join(@tmp, 'missing.decryptor') }
      PWN::Config::Env[:ai] = { active: 'openai', providers: { openai: { system_role_content: 'original' } } }
      expect { described_class.pwn_ai_apply_system_role(engine: 'openai', content: 'unsaved') }.to raise_error(/not saved/)
      expect(PWN::Config::Env.dig(:ai, :providers, :openai, :system_role_content)).to eq('original')
      expect(described_class).not_to receive(:persist_ai_selection)
      expect { described_class.pwn_ai_apply_system_role(engine: 'ollama', content: 'unsaved') }.to raise_error(/Active engine changed/)
    ensure
      PWN::Config::Env[:driver_opts] = previous_driver_opts
    end

    it 'forwards explicit none through the agent rather than silently using provider defaults' do
      PWN::Config::Env[:ai] = { active: 'openai', providers: { openai: { model: 'gpt-5.5', reasoning_effort: 'none' } } }
      expect(PWN::AI::Providers::OpenAI).to receive(:chat_with_tools).with(hash_including(reasoning_effort: 'none', think: false)).and_return(choices: [{ message: { role: 'assistant', content: 'fixture' } }])
      PWN::AI::Agent::Loop.send(:invoke_provider_chat, engine: :openai, messages: [], tools: [])
    end

    it 'forwards OpenAI effort through the agent into Chat Completions and Responses payloads' do
      PWN::Config::Env[:ai] = { active: 'openai', providers: { openai: { model: 'gpt-5', reasoning_effort: 'high' } } }
      expect(PWN::AI::Providers::OpenAI).to receive(:open_ai_rest_call).with(hash_including(rest_call: 'chat/completions', http_body: hash_including(reasoning_effort: 'high'))).and_return({ choices: [{ message: { role: 'assistant', content: 'offline fixture' } }] }.to_json)
      PWN::AI::Agent::Loop.send(:invoke_provider_chat, engine: :openai, messages: [{ role: 'user', content: 'fixture' }], tools: [])
      PWN::Config::Env[:ai][:providers][:openai][:model] = 'gpt-6-astra'
      expect(PWN::AI::Providers::OpenAI).to receive(:open_ai_rest_call).with(hash_including(rest_call: 'responses', http_body: hash_including(reasoning: { effort: 'high', summary: 'auto' }))).and_return({ output: [{ type: 'message', content: [{ type: 'output_text', text: 'offline fixture' }] }] }.to_json)
      PWN::AI::Agent::Loop.send(:invoke_provider_chat, engine: :openai, messages: [{ role: 'user', content: 'fixture' }], tools: [])
    end

    it 'forwards the Grok effort through the agent into the HTTP payload' do
      PWN::Config::Env[:ai] = { active: 'grok', providers: { grok: { model: 'grok-4.6', reasoning_effort: 'high' } } }
      expect(PWN::AI::Providers::Grok).to receive(:grok_rest_call).with(hash_including(http_body: hash_including(model: 'grok-4.6', reasoning_effort: 'high'))).and_return({ choices: [{ message: { role: 'assistant', content: 'offline fixture' } }] }.to_json)
      PWN::AI::Agent::Loop.send(:invoke_provider_chat, engine: :grok, messages: [{ role: 'user', content: 'fixture' }], tools: [])
    end

    it 'uses Enter for the current effort and permits cancellation in the legacy prompt' do
      input = StringIO.new("\nq\n")
      allow(input).to receive(:tty?).and_return(true)
      previous = $stdin
      $stdin = input
      selection = { engine: 'grok', model: 'grok-4.6', efforts: %w[low medium high], default: 'high' }
      expect(described_class.pwn_ai_prompt_reasoning(selection: selection)).to eq('high')
      expect(described_class.pwn_ai_prompt_reasoning(selection: selection)).to be_nil
    ensure
      $stdin = previous
    end

    it 'does not offer effort controls for unsupported models' do
      allow(PWN::AI::Providers::Ollama).to receive(:thinking_controls).and_return({ efforts: [], default: nil })
      allow(PWN::AI::Providers::OpenWebUI).to receive(:thinking_controls).and_return({ efforts: [], default: nil })
      expect(described_class.pwn_ai_reasoning_selection(engine: 'grok', model: 'grok-4')[:efforts]).to eq([])
      expect(described_class.pwn_ai_reasoning_selection(engine: 'openai', model: 'gpt-4o')[:efforts]).to eq([])
      expect(described_class.pwn_ai_reasoning_selection(engine: 'anthropic', model: 'claude-3-haiku')[:efforts]).to eq([])
      expect(described_class.pwn_ai_reasoning_selection(engine: 'gemini', model: 'gemini-2.5-pro')[:efforts]).to eq([])
      %w[ollama openwebui].each do |engine|
        expect(described_class.pwn_ai_reasoning_selection(engine: engine, model: 'fixture')[:efforts]).to eq([])
      end
    end

    it 'offers named effort levels only for models that publish them' do
      anthropic = described_class.pwn_ai_reasoning_selection(engine: 'anthropic', model: 'claude-sonnet-4-6')
      expect(anthropic[:efforts]).to eq(%w[low medium high])
      expect(anthropic[:default]).to eq('high')
      newer = described_class.pwn_ai_reasoning_selection(engine: 'anthropic', model: 'claude-opus-5-5')
      expect(newer[:efforts]).to eq(%w[low medium high xhigh max])
      expect(newer[:default]).to eq('medium')
      gemini = described_class.pwn_ai_reasoning_selection(engine: 'gemini', model: 'gemini-4-argon')
      expect(gemini[:efforts]).to eq(%w[low medium high])
      expect(gemini[:default]).to eq('medium')
      flash = described_class.pwn_ai_reasoning_selection(engine: 'gemini', model: 'gemini-3-flash')
      expect(flash[:efforts]).to eq(%w[minimal low medium high])
      allow(PWN::AI::Providers::Ollama).to receive(:thinking_controls).and_return({ efforts: %w[low medium high], default: 'medium' })
      ollama = described_class.pwn_ai_reasoning_selection(engine: 'ollama', model: 'gpt-oss')
      expect(ollama[:efforts]).to eq(%w[low medium high])
      expect(ollama[:default]).to eq('medium')
    end

    it 'offers only the reasoning levels the OpenAI API takes when the Codex catalog lists a client-side level' do
      levels = %w[low medium high xhigh max ultra].map { |effort| { effort: effort, description: effort } }
      allow(PWN::AI::Providers::OpenAI).to receive(:get_models).and_return(data: [{ id: 'gpt-6-astra', supported_reasoning_levels: levels, default_reasoning_level: 'ultra' }])
      selection = described_class.pwn_ai_reasoning_selection(engine: 'openai', model: 'gpt-6-astra')
      expect(selection[:efforts]).to eq(%w[low medium high xhigh max])
      expect(selection[:default]).to eq('max')
    end

    it 'cancels without changing any configuration or persisting' do
      PWN::Config::Env[:ai] = { active: 'ollama', providers: { ollama: { model: 'old' }, grok: { model: 'old', reasoning_effort: 'high' } } }
      before = Marshal.dump(PWN::Config::Env[:ai])
      expect(described_class).not_to receive(:persist_ai_selection)
      described_class.pwn_ai_run_model(args: %w[grok grok-4.6], prompt: ->(_selection) {})
      expect(Marshal.dump(PWN::Config::Env[:ai])).to eq(before)
    end

    it 'skips effort prompts when the selected model publishes no named levels' do
      PWN::Config::Env[:ai] = { active: 'ollama', providers: { ollama: { model: 'old', think: false } } }
      allow(described_class).to receive(:persist_ai_selection).and_return(false)
      allow(PWN::AI::Providers::Ollama).to receive(:thinking_controls).and_return({ efforts: [], default: nil })
      expect(PWN::AI::Providers::OpenAI).not_to receive(:get_models)
      prompt = double('prompt')
      expect(prompt).not_to receive(:call)
      described_class.pwn_ai_run_model(args: %w[ollama fixture], prompt: prompt)
      expect(PWN::Config::Env[:ai][:providers][:ollama]).to eq(model: 'fixture', think: false)
    end

    it 'merges reasoning and model into an encrypted sandbox vault without replacing other values' do
      require 'yaml'
      previous_driver_opts = PWN::Config::Env[:driver_opts]
      PWN::Config::Env[:driver_opts] = previous_driver_opts.to_h.dup
      path = File.join(@tmp, 'selection.yaml')
      key = Base64.strict_encode64('k' * 32)
      iv = Base64.strict_encode64('i' * 16)
      original = { ai: { active: 'ollama', providers: { openai: { model: 'old', key: 'fixture', reasoning_effort: 'low', oauth: { account_id: 'fixture' } }, ollama: { model: 'keep' } } }, unrelated: 'keep' }
      File.write(path, YAML.dump(original))
      File.write("#{path}.decryptor", YAML.dump(key: key, iv: iv))
      PWN::Vault.encrypt(file: path, key: key, iv: iv)
      PWN::Config::Env[:driver_opts][:pwn_env_path] = path
      PWN::Config::Env[:driver_opts][:pwn_dec_path] = "#{path}.decryptor"
      expect(described_class.persist_ai_selection(engine: 'openai', model: 'gpt-6-astra', reasoning_effort: 'high')).to be(true)
      expect(File.read(path)).not_to include('reasoning_effort')
      PWN::Vault.decrypt(file: path, key: key, iv: iv)
      original[:ai][:active] = 'openai'
      original[:ai][:providers][:openai].merge!(model: 'gpt-6-astra', reasoning_effort: 'high')
      expect(YAML.load_file(path, symbolize_names: true)).to eq(original)
    ensure
      PWN::Config::Env[:driver_opts] = previous_driver_opts
    end

    it 'offers catalog efforts before applying either model or effort' do
      PWN::Config::Env[:ai] = { active: 'ollama', providers: { ollama: { model: 'old' }, openai: { model: 'old', reasoning_effort: 'high' } } }
      allow(PWN::AI::Providers::OpenAI).to receive(:get_models).and_return(data: [{ id: 'gpt-6-astra', supported_reasoning_levels: [{ effort: 'low' }, { effort: 'high' }], default_reasoning_level: 'low' }])
      allow(described_class).to receive(:persist_ai_selection).and_return(false)
      described_class.pwn_ai_run_model(args: %w[openai gpt-6-astra], prompt: lambda { |selection|
        expect(PWN::Config::Env[:ai][:active]).to eq('ollama')
        expect(selection).to include(efforts: %w[low high], default: 'high')
        'low'
      })
      expect(PWN::Config::Env[:ai][:active]).to eq('openai')
      expect(PWN::Config::Env[:ai][:providers][:openai]).to include(model: 'gpt-6-astra', reasoning_effort: 'low')
      expect(described_class).to have_received(:persist_ai_selection).with(engine: 'openai', model: 'gpt-6-astra', reasoning_effort: 'low')
    end
  end

  def command_src
    [
      described_class,
      described_class::ASM,
      described_class::AI,
      described_class::Mesh,
      described_class::Vault
    ].map { |mod| File.read(mod.method(:add_commands).source_location.first) }.uniq.join("\n")
  end

  it 'does not register pwn-irc or define REPL::IRC' do
    described_class.add_commands
    expect(Pry::Commands.find_command('pwn-irc')).to be_nil
    expect(defined?(PWN::Runtime::REPL::IRC)).to be_nil
    expect(PWN::Comms::IRC).to be_a(Module)
  end

  describe 'ai.memory pinned engagement block' do
    it 'handles dotted commands locally in AI mode and registers the Pry command' do
      described_class.add_commands
      expect(Pry::Commands.find_command('ai.memory')).not_to be_nil
      expect(described_class).to receive(:pwn_ai_memory_command).with(pry: :fixture, args: %w[edit notes])
      expect(described_class.pwn_ai_dispatch_slash!(request: 'ai.memory edit notes', pry: :fixture)).to be(true)
    end

    it 'edits and reloads session notes without changing the original goal' do
      require 'tmpdir'
      require 'pwn/engagement/memory'
      pi = Struct.new(:config).new(Struct.new(:pwn_ai_session_id).new('memory-fixture'))
      allow(PWN::AI::Sessions).to receive(:load).with(session_id: 'memory-fixture').and_return([{ role: 'user', content: 'original goal' }])
      Dir.mktmpdir do |root|
        out = StringIO.new
        described_class.pwn_ai_memory_command(pry: pi, args: ['edit', 'verified evidence'], root: root, output: out)
        described_class.pwn_ai_memory_command(pry: pi, args: [], root: root, output: out)
        expect(out.string).to include('original goal', 'verified evidence')
        expect(JSON.parse(File.read(File.join(root, 'memory-fixture', 'engagement-memory.json')))['notes']).to eq('verified evidence')
      end
    end
  end

  describe 'ai.profile routing selection' do
    it 'validates and selects a profile without mutating provider defaults' do
      pi = Struct.new(:config).new(Struct.new(:pwn_ai_profile).new)
      env = { ai: { active: 'openai', agent: { profiles: { local: { provider: 'ollama', model: 'fixture' } } } } }
      untouched = Marshal.load(Marshal.dump(env))
      output = StringIO.new
      route = described_class.pwn_ai_profile_command(pry: pi, args: ['local'], env: env, output: output)
      expect(route).to include(provider: :ollama, model: 'fixture')
      expect(pi.config.pwn_ai_profile).to eq('local')
      expect(env).to eq(untouched)
      expect { described_class.pwn_ai_profile_command(pry: pi, args: ['missing'], env: env, output: output) }.to raise_error(ArgumentError)
      expect(pi.config.pwn_ai_profile).to eq('local')
    end

    it 'registers and dispatches ai.profile locally' do
      described_class.add_commands
      expect(Pry::Commands.find_command('ai.profile')).not_to be_nil
      expect(described_class).to receive(:pwn_ai_profile_command).with(pry: :fixture, args: ['local'])
      expect(described_class.pwn_ai_dispatch_slash!(request: 'ai.profile local', pry: :fixture)).to be(true)
    end
  end

  it 'launches pwn-ai from a local startup hook without changing ordinary start' do
    stub_const('PWN::Config::Env', { driver_opts: {} })
    allow(PWN::Runtime::MonkeyPatch).to receive(:pry)
    allow(described_class).to receive(:add_commands)
    allow(described_class).to receive(:add_hooks)
    allow(described_class).to receive(:enable_autocomplete)
    allow(described_class).to receive(:refresh_ps1_proc).and_return(proc { '' })
    allow(Pry.config).to receive(:hooks).and_return(Pry::Hooks.new)
    pi = double('pry', config: Pry::Config.new)
    expect(pi).to receive(:run_command).with('pwn-ai')
    expect(Pry).to receive(:start) do |_main, options|
      options.fetch(:hooks).exec_hook(:before_session, StringIO.new, TOPLEVEL_BINDING, pi)
      expect(pi.config.pwn_ai_startup_session_id).to eq('prepared-session')
    end
    expect(PWN::AI::Sessions).to receive(:register_activity_owner).and_call_original
    described_class.start(ai_session_id: 'prepared-session')
  end

  it 'uses the prepared CLI session rather than creating a second session on activation' do
    described_class.add_commands
    config = Pry::Config.new
    config.pwn_ai_startup_session_id = 'ingested-session'
    allow(PWN::AI::Sessions).to receive(:activate).with(session_id: 'ingested-session').and_return(nil)
    pi = double('pry', config: config)
    allow(described_class).to receive(:install_pwn_ai_completer!)
    allow(PWN::AI::ModuleSkills).to receive(:install)
    allow(PWN::Config::Mgmt).to receive(:load_skills)
    allow(PWN::Config::Mgmt).to receive(:load_memory)
    allow(PWN::AI::Memory).to receive(:load).and_return({})
    allow(PWN::AI::Cron).to receive(:list).and_return({})
    expect(PWN::AI::Sessions).not_to receive(:create)
    command = Pry::Commands.find_command('pwn-ai').new(pry_instance: pi, output: StringIO.new)
    command.process
    expect(config.pwn_ai_session_id).to eq('ingested-session')
    expect(config.pwn_ai_startup_session_id).to be_nil
  end

  it 'documents session activation and the profile and pinned memory helpers' do
    expect { described_class.help }.to output(/pwn_ai_activation_session.*pwn_ai_profile_command.*pwn_ai_memory_command/m).to_stdout
  end

  it 'treats CTRL+D as back when pwn-ai is active instead of exiting Pry' do
    described_class.add_commands
    config = Pry::Config.new
    config.pwn_ai = true
    config.pwn_ai_agent = true
    config.pwn_ai_speak = true
    config.color = false
    pi = double('pry', config: config)
    allow(described_class).to receive(:restore_pwn_ai_completer!)
    described_class.leave_special_mode!(pry: pi)
    expect(config.pwn_ai).to eq(false)
    expect(config.pwn_ai_agent).to eq(false)
    expect(config.pwn_ai_speak).to eq(false)
    expect(config.color).to eq(true)
    expect(Pry::Commands.find_command('back')).not_to be_nil
  end

  it 'returns nil from pwn-ai input on EOF so Pry can run the CTRL+D handler' do
    pi = double('pry', config: Pry::Config.new)
    allow(Reline).to receive(:readmultiline).and_return(nil)
    input = described_class::PWNMultiLineInput.new(pi)
    allow(input).to receive(:ensure_tmux_extended_keys)
    expect(input.readline('> ')).to be_nil
  end

  it 'should display information for authors' do
    authors_response = PWN::Runtime::REPL
    expect(authors_response).to respond_to :authors
  end

  it 'should display information for existing help method' do
    help_response = PWN::Runtime::REPL
    expect(help_response).to respond_to :help
  end

  it 'does not append plan usage to the pwn.ai PS1' do
    src = File.read(described_class.method(:refresh_ps1_proc).source_location.first)
    expect(src).not_to include('plan_usage_glyph')
    expect(src).not_to include('PWN::AI.plan_usage')
    expect(src).to include('current_context_length')
  end

  it 'paints (TRACE) in red on the PS1 when toggle-trace is on, not green (DEBUG)' do
    src = File.read(described_class.method(:refresh_ps1_proc).source_location.first)
    expect(src).to include('pwn_ai_trace')
    expect(src).to include('(TRACE)')
    expect(src).to match(/\\e\[31m.*\(TRACE\)/)
    expect(src).to match(/pwn_ai_trace.*\(TRACE\)/m)
    expect(src).to match(/pwn_ai_debug.*\(DEBUG\)/m)
  end

  it 'formats compact token counts for the PS1 budget' do
    expect(described_class.compact_context_tokens(tokens: 0)).to eq('0')
    expect(described_class.compact_context_tokens(tokens: 26_000)).to eq('26K')
    expect(described_class.compact_context_tokens(tokens: 500_000)).to eq('500K')
  end

  it 'ready_tty! exists and the pwn-ai path resets the TTY before the next PS1' do
    expect(described_class).to respond_to :ready_tty!
    hook = File.read(described_class.method(:add_hooks).source_location.first)
    expect(hook).to match(/ready_tty!/)
    expect(hook).to match(/request\.replace\('nil'\)/)
    reader = File.read(described_class.const_get(:PWNMultiLineInput).instance_method(:readline).source_location.first)
    expect(reader).to match(/ready_tty!/)
  end

  it 'reinstalls generated module skills into ~/.pwn/skills before load_skills on pwn-ai start' do
    src = command_src
    expect(src).to match(/ModuleSkills\.install/)
    expect(src).to match(/ModuleSkills\.install.*load_skills|install_default_skills.*load_skills/m)
  end

  it 'ready_tty! halts leftover spinner workers so PS1 can redraw without Enter' do
    src = File.read(described_class.method(:ready_tty!).source_location.first)
    expect(src).to match(/halt_all!/)
    expect(described_class.method(:add_hooks).source_location).not_to be_nil
    hook = File.read(described_class.method(:add_hooks).source_location.first)
    expect(hook).to match(/ensure/)
    expect(hook).to match(/ready_tty!/)
    io = StringIO.new
    spin = PWN::Log::TTYSpinner.start(output: io, format: :dots)
    worker = spin.pwn_worker_thread
    expect(worker).to be_a(Thread)
    expect(worker.alive?).to eq true
    described_class.ready_tty!(io: io)
    expect(worker.alive?).to eq false
    expect(spin.done?).to eq true
  end

  describe 'pwn-ai completion menus' do
    it 'handles idle steering and empty steering locally without eval or a model call' do
      pry = double('local pry')
      expect(pry).not_to receive(:eval)
      expect(PWN::AI::Agent::Loop).not_to receive(:run)
      expect { expect(described_class.pwn_ai_dispatch_slash!(request: '/steer', pry: pry)).to be(true) }.to output(%r{Usage: /steer <instruction>}).to_stdout
      expect { expect(described_class.pwn_ai_dispatch_slash!(request: '/steer stop', pry: pry)).to be(true) }.to output(/no active request/).to_stdout
      expect(described_class.pwn_ai_complete(target: '/st', line: '/st')).to include('/steer')
      expect { described_class.pwn_ai_dispatch_slash!(request: '/help', pry: pry) }.to output(%r{/steer <instruction>}).to_stdout
    end

    it 'classifies leading slash as command, other slash as path, else ruby' do
      expect(described_class).to respond_to(:pwn_ai_complete_kind)
      expect(described_class.pwn_ai_complete_kind(line: '/cron')).to eq(:command)
      expect(described_class.pwn_ai_complete_kind(line: '/skills rec')).to eq(:command)
      expect(described_class.pwn_ai_complete_kind(line: 'open /opt/pwn')).to eq(:path)
      expect(described_class.pwn_ai_complete_kind(line: '~/src/foo')).to eq(:path)
      expect(described_class.pwn_ai_complete_kind(line: 'PWN::Scan::Nmap')).to eq(:ruby)
      expect(described_class.pwn_ai_complete_kind(line: '')).to eq(:ruby)
    end

    it 'completes slash commands including cron/skills/sessions' do
      hits = described_class.pwn_ai_complete(target: '/sk', line: '/sk')
      expect(hits).to include('/skills')
      hits = described_class.pwn_ai_complete(target: '/', line: '/')
      %w[/cron /skills /sessions /memory /debug /trace /back /help /model /learning /mcp /system-role].each do |cmd|
        expect(hits).to include(cmd)
      end
      hits = described_class.pwn_ai_complete(target: 'li', line: '/cron li')
      expect(hits).to include('list')
      hits = described_class.pwn_ai_complete(target: 'li', line: '/model li')
      expect(hits).to include('list')
      hits = described_class.pwn_ai_complete(target: 'll', line: '/model list ll')
      expect(hits).to include('llms')
      hits = described_class.pwn_ai_complete(target: '/m', line: '/m')
      expect(hits).to include('/mcp')
      hits = described_class.pwn_ai_complete(target: 'co', line: '/mcp co')
      expect(hits).to include('connect')
      hits = described_class.pwn_ai_complete(target: 'to', line: '/mcp list to')
      expect(hits).to include('tools')
      hits = described_class.pwn_ai_complete(target: 'com', line: '/mcp connect com')
      expect(hits).to include('combo_nation')
      hits = described_class.pwn_ai_complete(target: 'use', line: '/mcp us')
      expect(hits).to include('use')
    end

    it 'completes host-native paths when slash is not the first character' do
      Dir.mktmpdir('pwn-ai-path') do |dir|
        FileUtils.mkdir_p(File.join(dir, 'alpha'))
        File.write(File.join(dir, 'alpha', 'readme.md'), 'x')
        File.write(File.join(dir, 'bravo.txt'), 'y')
        prefix = File.join(dir, 'a')
        hits = described_class.pwn_ai_complete(
          target: prefix,
          line: "read #{prefix}"
        )
        expect(hits.any? { |h| h.end_with?('/alpha/') || h.end_with?('/alpha') }).to eq true
      end
    end

    it 'installs the completer from pwn-ai and restores Pry Ruby completion on back' do
      src = command_src
      expect(src).to match(/install_pwn_ai_completer!/)
      expect(src).to match(/restore_pwn_ai_completer!/)
      expect(src).to include("Pry::Commands.create_command 'pwn-ai'")
      expect(src).to include("Pry::Commands.create_command 'back'")
    end

    it 'dispatches matching leading-slash commands locally instead of Loop.run' do
      hook = File.read(described_class.method(:add_hooks).source_location.first)
      expect(hook).to match(/pwn_ai_dispatch_slash!/)
      expect(described_class).to respond_to(:pwn_ai_dispatch_slash!)
    end

    it 'switches the live engine and model via /model without Loop.run' do
      expect(described_class).to respond_to(:pwn_ai_run_model)
      PWN::Config::Env[:ai] ||= {}
      PWN::Config::Env[:ai][:providers] ||= {}
      PWN::Config::Env[:ai][:providers][:grok] ||= {}
      prev_active = PWN::Config::Env[:ai][:active]
      prev_model = PWN::Config::Env[:ai][:providers][:grok][:model]
      allow(described_class).to receive(:persist_ai_selection).and_return(false)
      out = described_class.pwn_ai_run_model(args: %w[grok pwn-ai-test-model])
      expect(PWN::Config::Env[:ai][:active].to_s).to eq('grok')
      expect(PWN::Config::Env[:ai][:providers][:grok][:model]).to eq('pwn-ai-test-model')
      expect(out.to_s).to match(/grok/i)
    ensure
      if PWN::Config::Env.is_a?(Hash) && PWN::Config::Env[:ai].is_a?(Hash)
        PWN::Config::Env[:ai][:active] = prev_active if defined?(prev_active)
        PWN::Config::Env[:ai][:providers][:grok][:model] = prev_model if defined?(prev_model) && PWN::Config::Env[:ai][:providers][:grok].is_a?(Hash)
      end
    end

    it 'lists llm ids from the active provider via /model list llms' do
      expect(described_class).to respond_to(:pwn_ai_list_llms)
      PWN::Config::Env[:ai] ||= {}
      prev_active = PWN::Config::Env[:ai][:active]
      PWN::Config::Env[:ai][:active] = 'grok'
      allow(PWN::AI::Providers::Grok).to receive(:get_models).and_return(
        [{ id: 'grok-test-a' }, { id: 'grok-test-b' }]
      )
      ids = described_class.pwn_ai_run_model(args: %w[list llms])
      expect(ids).to eq(%w[grok-test-a grok-test-b])
    ensure
      PWN::Config::Env[:ai][:active] = prev_active if PWN::Config::Env.is_a?(Hash) && PWN::Config::Env[:ai].is_a?(Hash)
    end

    it 'lists OpenAI Codex catalog slugs via /model list llms' do
      PWN::Config::Env[:ai] ||= {}
      prev_active = PWN::Config::Env[:ai][:active]
      PWN::Config::Env[:ai][:active] = 'openai'
      allow(PWN::AI::Providers::OpenAI).to receive(:get_models).and_return(
        { models: [{ slug: 'gpt-5.5' }, { slug: 'gpt-6-astra', display_name: 'GPT-6-Astra' }] }
      )
      ids = described_class.pwn_ai_run_model(args: %w[list llms])
      expect(ids).to eq(%w[gpt-5.5 gpt-6-astra])
    ensure
      PWN::Config::Env[:ai][:active] = prev_active if PWN::Config::Env.is_a?(Hash) && PWN::Config::Env[:ai].is_a?(Hash)
    end

    it 'lists MCP backends via /mcp without Loop.run or hardware' do
      expect(described_class.pwn_ai_dispatch_slash!(request: '/mcp backends', pry: :fixture)).to eq(true)
      result = described_class.pwn_ai_run_mcp(args: %w[list])
      expect(result[:backends].map { |row| row[:name] }).to include('combo_nation')
      call = described_class.send(:pwn_ai_mcp_call_args, tokens: %w[msg=hi option=5.10])
      expect(call[:arguments]).to include('msg' => 'hi', 'option' => '5.10')
      expect(call[:option]).to be_nil
    end

    it 'routes /mcp use and /mcp <backend> call to a non-ComboNation client' do
      probe = Module.new do
        def self.connect(opts = {})
          { connected: true, allow_hardware: opts[:allow_hardware] }
        end

        def self.disconnect(opts = {})
          opts[:session]
          { disconnected: true }
        end

        def self.list_tools(opts = {})
          opts[:session]
          [{ 'name' => 'echo' }]
        end

        def self.call_tool(opts = {})
          { parsed: { 'name' => opts[:name], 'arguments' => opts[:arguments] }, is_error: false }
        end
      end
      probe.const_set(:TOOLS, %w[echo])
      PWN::AI::MCP.const_set(:Probe, probe)
      PWN::AI::MCP.reset!
      expect(described_class.pwn_ai_run_mcp(args: %w[use probe])).to include(backend: 'probe')
      hits = described_class.pwn_ai_complete(target: 'e', line: '/mcp call e')
      expect(hits).to include('echo')
      expect(hits).not_to include('menu_catalog')
      result = described_class.pwn_ai_run_mcp(args: %w[probe call echo msg=hi])
      expect(result[:backend]).to eq('probe')
      expect(result[:parsed]).to include('name' => 'echo', 'arguments' => { 'msg' => 'hi' })
    ensure
      PWN::AI::MCP.send(:remove_const, :Probe) if PWN::AI::MCP.const_defined?(:Probe, false)
      PWN::AI::MCP.reset!
    end
  end

  describe 'pwn-mesh transports' do
    it 'selects mqtt serial bluetooth or tcp from config' do
      expect(described_class.send(:mesh_transport, env: {})).to eq(:auto)
      expect(described_class.send(:mesh_transport, env: { transport: 'auto' })).to eq(:auto)
      expect(described_class.send(:mesh_transport, env: { transport: 'serial' })).to eq(:serial)
      expect(described_class.send(:mesh_transport, env: { transport: 'bluetooth' })).to eq(:bluetooth)
      expect(described_class.send(:mesh_transport, env: { transport: 'tcp' })).to eq(:tcp)
      expect(described_class.send(:mesh_transport, env: { transport: 'mqtt' })).to eq(:mqtt)
    end

    it 'probes serial then bluetooth then tcp then mqtt unless /transport pinned' do
      require 'meshtastic'
      env = {
        transport: 'auto',
        serial: { port: '/dev/ttyUSB0', baud: 115_200, bits: 8, stop: 1, parity: :none },
        bluetooth: { address: 'AA:BB:CC:DD:EE:FF' },
        tcp: { host: '127.0.0.1', port: 4403 },
        mqtt: { host: 'mqtt.example', port: 1883, tls: false, user: 'u', pass: 'p' }
      }
      PWN.send(:remove_const, :MeshTransport) if PWN.const_defined?(:MeshTransport)
      expect(Meshtastic::Serial).to receive(:connect).and_raise(IOError, 'no serial')
      expect(Meshtastic::Bluetooth).to receive(:connect).and_raise(IOError, 'no ble')
      expect(Meshtastic::TCP).to receive(:connect).and_raise(IOError, 'no tcp')
      expect(described_class).to receive(:mesh_mqtt_connect).and_return(:mqtt_obj)
      expect(described_class.send(:mesh_connect, env: env)).to eq(:mqtt_obj)
      expect(PWN.const_get(:MeshTransport)).to eq(:mqtt)
    ensure
      PWN.send(:remove_const, :MeshTransport) if PWN.const_defined?(:MeshTransport)
    end

    it 'passes MQTT connect a hash and does not treat string false as TLS' do
      require 'meshtastic'
      env = {
        mqtt: { host: 'mqtt.example', port: 1883, tls: 'false', user: 'u', pass: 'p' }
      }
      expect(described_class).to receive(:mesh_mqtt_connect).with(
        options: hash_including(host: 'mqtt.example', port: 1883, tls: false, username: 'u', password: 'p')
      ).and_return(:mqtt_obj)
      expect(described_class.send(:mesh_connect_one, env: env, transport: :mqtt)).to eq(:mqtt_obj)
    end

    it 'lists every auto-probe failure instead of only the MQTT TLS error' do
      require 'openssl'
      require 'meshtastic'
      env = {
        transport: 'auto',
        serial: { port: '/dev/ttyUSB0', baud: 115_200, bits: 8, stop: 1, parity: :none },
        bluetooth: { address: 'AA:BB:CC:DD:EE:FF' },
        tcp: { host: '127.0.0.1', port: 4403 },
        mqtt: { host: 'mqtt.example', port: 1883, tls: true, user: 'u', pass: 'p' }
      }
      PWN.send(:remove_const, :MeshTransport) if PWN.const_defined?(:MeshTransport)
      expect(Meshtastic::Serial).to receive(:connect).and_raise(IOError, 'no serial')
      expect(Meshtastic::Bluetooth).to receive(:connect).and_raise(IOError, 'no ble')
      expect(Meshtastic::TCP).to receive(:connect).and_raise(IOError, 'no tcp')
      expect(described_class).to receive(:mesh_mqtt_connect).and_raise(
        OpenSSL::SSL::SSLError, 'SSL_connect unexpected eof while reading'
      )
      expect { described_class.send(:mesh_connect, env: env) }.to raise_error(
        IOError, /serial: IOError: no serial.*mqtt: OpenSSL::SSL::SSLError: SSL_connect unexpected eof/m
      )
    ensure
      PWN.send(:remove_const, :MeshTransport) if PWN.const_defined?(:MeshTransport)
    end

    it 'stops auto-probe on the first transport that connects' do
      require 'meshtastic'
      env = { transport: 'auto', serial: { port: '/dev/ttyUSB0', baud: 115_200, bits: 8, stop: 1, parity: :none } }
      PWN.send(:remove_const, :MeshTransport) if PWN.const_defined?(:MeshTransport)
      expect(Meshtastic::Serial).to receive(:connect).and_return(:serial_obj)
      expect(Meshtastic::Serial).to receive(:wait_for_config).and_return(:serial_obj)
      expect(Meshtastic::Bluetooth).not_to receive(:connect)
      expect(Meshtastic::TCP).not_to receive(:connect)
      expect(described_class).not_to receive(:mesh_mqtt_connect)
      expect(described_class.send(:mesh_connect, env: env)).to eq(:serial_obj)
      expect(PWN.const_get(:MeshTransport)).to eq(:serial)
    ensure
      PWN.send(:remove_const, :MeshTransport) if PWN.const_defined?(:MeshTransport)
    end

    it 'connects send_text subscribe and disconnect through the configured Meshtastic module' do
      require 'meshtastic'
      env = {
        transport: 'serial',
        serial: { port: '/dev/ttyUSB0', baud: 115_200, bits: 8, stop: 1, parity: :none }
      }
      expect(Meshtastic::Serial).to receive(:connect).with(
        hash_including(block_dev: '/dev/ttyUSB0', baud: 115_200, data_bits: 8, stop_bits: 1, parity: :none)
      ).and_return(:serial_obj)
      expect(Meshtastic::Serial).to receive(:wait_for_config).with(hash_including(serial_obj: :serial_obj)).and_return(:serial_obj)
      expect(described_class.send(:mesh_connect, env: env)).to eq(:serial_obj)

      expect(Meshtastic::Serial).to receive(:send_text).with(
        hash_including(serial_obj: :serial_obj, text: 'hi', to: '!ffffffff')
      )
      described_class.send(:mesh_send_text, env: env, obj: :serial_obj, text: 'hi', from: '!abcd', channel: 8, psks: {}, to: '!ffffffff')

      expect(Meshtastic::Serial).to receive(:subscribe).with(
        hash_including(serial_obj: :serial_obj)
      )
      described_class.send(:mesh_subscribe, env: env, obj: :serial_obj, psks: {}, on_message: proc {})

      expect(Meshtastic::Serial).to receive(:disconnect).with(hash_including(serial_obj: :serial_obj))
      described_class.send(:mesh_disconnect, env: env, obj: :serial_obj)
    end

    it 'wires pwn-mesh TX/RX to mesh_connect mesh_subscribe mesh_send_text mesh_disconnect' do
      src = command_src
      expect(src).to match(/mesh_connect/)
      expect(src).to match(/mesh_subscribe/)
      expect(src).to match(/mesh_send_text/)
      leave = File.read(described_class.method(:leave_special_mode!).source_location.first)
      expect(leave).to match(/mesh_disconnect/)
    end

    it 'passes bluetooth_obj to Bluetooth subscribe and send_text' do
      require 'meshtastic'
      env = { transport: 'bluetooth', bluetooth: { address: 'AA:BB:CC:DD:EE:FF' } }
      PWN.send(:remove_const, :MeshTransport) if PWN.const_defined?(:MeshTransport)
      PWN.const_set(:MeshTransport, :bluetooth)
      expect(Meshtastic::Bluetooth).to receive(:send_text).with(
        hash_including(bluetooth_obj: :ble, text: 'hi', to: '!ffffffff')
      )
      described_class.send(:mesh_send_text, env: env, obj: :ble, text: 'hi', to: '!ffffffff', channel: 8)
      expect(Meshtastic::Bluetooth).to receive(:subscribe).with(
        hash_including(bluetooth_obj: :ble)
      )
      described_class.send(:mesh_subscribe, env: env, obj: :ble, psks: {}, on_message: proc {})
    ensure
      PWN.send(:remove_const, :MeshTransport) if PWN.const_defined?(:MeshTransport)
    end

    it 'preserves multi-component MQTT broker paths' do
      expect(described_class.send(:mesh_mqtt_region, region: 'US/UT')).to eq('US/UT')
      expect(described_class.send(:mesh_mqtt_region, region: 'EU_868')).to eq('EU_868')
    end

    it 'receives a real protobuf envelope on the configured regional MQTT path' do
      require 'meshtastic'
      topic = 'msh/US/UT/2/e/LongFast/!11223344'
      packet = Meshtastic::MeshPacket.new(from: 0x11223344, to: 0xffffffff,
                                          decoded: Meshtastic::Data.new(portnum: :TEXT_MESSAGE_APP, payload: 'regional fixture'))
      frame = Struct.new(:topic, :payload).new(topic, Meshtastic::ServiceEnvelope.new(packet: packet).to_proto)
      broker = double('broker')
      filter = nil
      allow(broker).to receive(:subscribe) { |path, _qos| filter = path }
      allow(broker).to receive(:get_packet) { |&block| block.call(frame) if topic.start_with?(filter.delete_suffix('#')) }
      allow(broker).to receive(:disconnect)
      received = []
      described_class.send(:mesh_subscribe, env: { transport: 'mqtt' }, obj: broker,
                                            region: 'US/UT', topic: '2/e/LongFast/#', psks: { LongFast: 'AQ==' },
                                            on_message: proc { |msg| received << msg.dig(:packet, :decoded, :payload) })
      expect(received).to eq(['regional fixture'])
    end

    it 'uses the named device channel index instead of forcing slot zero' do
      require 'meshtastic'
      obj = { proto_data: [{ channel: { index: 3, role: :SECONDARY, settings: { name: 'LongFast' } } }] }
      env = { transport: 'serial', channel: { active: 'LongFast', LongFast: { channel_num: 99 } } }
      allow(described_class).to receive(:mesh_wait_tx_slot).and_return(:ok)
      expect(Meshtastic::Serial).to receive(:send_text).with(hash_including(channel: 3))
      described_class.send(:mesh_send_text, env: env, obj: obj, channel: 99, text: 'slot three')
    end

    it 'sends LongFast on the device index for that name instead of assuming slot zero' do
      require 'meshtastic'
      obj = {
        proto_data: [
          { channel: { index: 0, role: :PRIMARY, settings: { name: '' } } },
          { channel: { index: 2, role: :SECONDARY, settings: { name: 'LongFast' } } }
        ]
      }
      env = {
        transport: 'serial',
        channel: { active: 'LongFast', LongFast: { psk: 'AQ==', channel_num: 8, topic: '2/e/LongFast/#' } }
      }
      allow(described_class).to receive(:mesh_wait_tx_slot).and_return(:ok)
      expect(Meshtastic::Serial).to receive(:send_text).with(hash_including(channel: 2, text: 'hello LongFast'))
      described_class.send(:mesh_send_text, env: env, obj: obj, text: 'hello LongFast')
    end

    it 'sends LongFast on the last radio listing even when the firmware name is blank' do
      require 'meshtastic'
      obj = {
        proto_data: [
          { channel: { index: 0, settings: { name: '' }, role: :PRIMARY } },
          { channel: { index: 1, settings: { name: '' }, role: :SECONDARY } },
          { channel: { index: 2, settings: { name: '' }, role: :SECONDARY } }
        ]
      }
      env = {
        transport: 'serial',
        channel: { active: 'LongFast', LongFast: { psk: 'AQ==', channel_num: 8 } }
      }
      allow(described_class).to receive(:mesh_wait_tx_slot).and_return(:ok)
      expect(Meshtastic::Serial).to receive(:send_text).with(hash_including(channel: 2, text: 'hello LongFast'))
      described_class.send(:mesh_send_text, env: env, obj: obj, text: 'hello LongFast')
    end

    it 'sends MQTT on a named channel without requiring a radio slot' do
      require 'meshtastic'
      PWN.send(:remove_const, :MeshTransport) if PWN.const_defined?(:MeshTransport)
      PWN.const_set(:MeshTransport, :mqtt)
      env = {
        transport: 'mqtt',
        channel: { active: 'LongFast', LongFast: { psk: 'cHdu', region: 'US/UT', topic: '2/e/LongFast/#', channel_num: 99 } }
      }
      expect(Meshtastic::MQTT).to receive(:send_text).with(hash_including(text: 'hello LongFast', to: '!ffffffff'))
      described_class.send(:mesh_send_text, env: env, obj: :mqtt, text: 'hello LongFast', to: '!ffffffff')
    ensure
      PWN.send(:remove_const, :MeshTransport) if PWN.const_defined?(:MeshTransport)
    end

    it 'paints outbound text into the conversation pane' do
      require 'meshtastic'
      win = double('rx', maxx: 80)
      allow(win).to receive(:attron)
      allow(win).to receive(:attroff)
      allow(win).to receive(:addstr)
      allow(win).to receive(:refresh)
      allow(Curses).to receive(:color_pair).and_return(0)
      %i[MeshRxBodyWin MeshMutex MeshColors MeshLastColor MeshRxState].each do |c|
        PWN.send(:remove_const, c) if PWN.const_defined?(c)
      end
      PWN.const_set(:MeshRxBodyWin, win)
      PWN.const_set(:MeshMutex, Mutex.new)
      PWN.const_set(:MeshColors, [1])
      PWN.const_set(:MeshLastColor, 1)
      PWN.const_set(:MeshRxState, {})
      allow(Meshtastic::MQTT).to receive(:send_text)
      described_class.send(
        :mesh_send_text,
        env: { transport: 'mqtt', channel: { active: 'LongFast', LongFast: { psk: 'AQ==', topic: '2/e/LongFast/#' } } },
        obj: :mqtt,
        from: '!aabbccdd',
        text: 'hello from me'
      )
      expect(win).to have_received(:addstr).with(a_string_including('hello from me'))
    ensure
      %i[MeshRxBodyWin MeshMutex MeshColors MeshLastColor MeshRxState MeshLastTx].each do |c|
        PWN.send(:remove_const, c) if PWN.const_defined?(c)
      end
    end

    it 'merges meshtastic menu changes into pwn.yaml like persist_ai_selection' do
      Dir.mktmpdir do |dir|
        yaml = File.join(dir, 'pwn.yaml')
        dec = "#{yaml}.decryptor"
        File.write(yaml, YAML.dump({ plugins: { meshtastic: { transport: 'mqtt', channel: { active: 'LongFast' } } } }))
        PWN::Vault.create(file: yaml, decryptor_file: dec)
        credentials = YAML.safe_load_file(dec, symbolize_names: true)
        prev = PWN::Config::Env[:driver_opts]
        PWN::Config::Env[:driver_opts] = { pwn_env_path: yaml, pwn_dec_path: dec }
        described_class.persist_mesh_env(
          mesh: { transport: 'serial', channel: { active: 'LongFast' }, serial: { port: '/dev/ttyACM0' } }
        )
        cfg = PWN::Vault.dump({ file: yaml }.merge(credentials))
        expect(cfg.dig(:runtime, :repl, :mesh, :transport).to_s).to eq('serial')
        expect(cfg.dig(:runtime, :repl, :mesh, :channel, :active).to_s).to eq('LongFast')
        expect(cfg.dig(:runtime, :repl, :mesh, :serial, :port)).to eq('/dev/ttyACM0')
      ensure
        PWN::Config::Env[:driver_opts] = prev if defined?(prev)
      end
    end

    it 'runs a curses-owned console rather than a Reline echo worker' do
      src = command_src
      expect(src).to include('mesh_console_loop')
      expect(src).not_to include('cursor_pos = Reline.point')
      expect(src).not_to include('cursor_pos = Readline.point')
    end
  end

  describe 'pwn-mesh slash menus' do
    it 'handles the submitted slash command without reading an editor buffer' do
      described_class.add_hooks
      pi = double('pry', config: Pry::Config.new, input: Object.new)
      pi.config.pwn_mesh = true
      request = +"/status\n"
      expect(described_class).to receive(:mesh_ui_puts).with(hash_including(text: /active channel=LongFast/))
      Pry.config.hooks.exec_hook(:after_read, request, pi)
      expect(request).to eq('nil')
    end

    it 'accepts the newline string returned by curses getch' do
      keys = [Curses::KEY_DOWN, "\n", nil]
      expect(described_class.mesh_menu_pick(items: %w[LongFast PWN], getch: proc { keys.shift })).to eq('PWN')
    end

    it 'draws continuous Unicode borders without terminal alternate-character-set assumptions' do
      win = double('window', maxx: 12, maxy: 4)
      allow(win).to receive(:setpos)
      allow(win).to receive(:addstr)
      described_class.send(:mesh_box!, win: win)
      expect(win).to have_received(:addstr).with('╭──────────╮')
      expect(win).to have_received(:addstr).with('╰──────────╯')
      expect(win).to have_received(:addstr).with('│').exactly(4).times
    end

    it 'wraps complete incoming text instead of discarding the right-hand side' do
      expect(described_class.send(:mesh_wrap_text, text: 'abcdefghijk', width: 5)).to eq(%w[abcde fghij k])
    end

    it 'queues subscription errors for visible reporting on the curses thread' do
      events = Queue.new
      stub_const('PWN::MeshEvents', events)
      allow(described_class).to receive(:mesh_subscribe).and_raise(IOError, 'fixture disconnect')
      thread = described_class.send(:mesh_start_rx!, env: mesh_env, obj: :fixture)
      expect(thread.join(2)).to eq(thread)
      expect(events.pop[:text]).to include('RX failed: IOError: fixture disconnect')
    ensure
      PWN.send(:remove_const, :MeshSubThread) if PWN.const_defined?(:MeshSubThread)
    end

    it 'reads, submits and clears commands entirely through curses input' do
      pi = double('pry', config: Pry::Config.new)
      pi.config.pwn_mesh = true
      keys = '/status'.chars + ["\n", "\u0004"]
      renders = []
      allow(described_class).to receive(:mesh_draw_input) { |opts| renders << opts[:text].dup }
      expect(Reline).not_to receive(:line_buffer)
      expect(described_class).to receive(:mesh_submit).with(request: '/status', pry: pi)
      described_class.send(:mesh_console_loop, pry: pi, getch: proc { keys.shift })
      expect(renders).to include('/status')
      expect(renders.last).to eq('')
    end

    it 'selects the active MQTT topic and its actual channel name for encryption' do
      mesh_env[:channel][:active] = 'LongFast'
      mesh_env[:channel][:LongFast] = { topic: '2/e/LongFast/#', psk: 'AQ==', channel_num: 93 }
      expect(described_class.send(:mesh_active_psks, env: mesh_env)).to eq(LongFast: 'AQ==')
      mesh_env[:channel][:active] = 'LongFast'
      expect(described_class.send(:mesh_mqtt_topic, env: mesh_env, topic: '2/e/#')).to eq('2/e/LongFast/#')
    end

    it 'shows radio text from every device slot' do
      stub_const('PWN::MeshTransport', :serial)
      mesh_env[:channel][:LongFast][:radio_index] = 3
      expect(described_class).to receive(:mesh_maybe_dispatch_to_pwn_ai)
      described_class.send(:mesh_handle_rx, msg: { packet: { channel: 0, decoded: { portnum: 1, payload: 'other channel' } } })
    end

    let(:mesh_env) do
      {
        transport: 'mqtt',
        serial: { port: '/dev/ttyUSB0', baud: 115_200, bits: 8, stop: 1, parity: :none },
        bluetooth: { address: 'AA:BB:CC:DD:EE:FF' },
        tcp: { host: '127.0.0.1', port: 4403 },
        mqtt: { host: 'mqtt.meshtastic.org', port: 1883 },
        channel: {
          active: 'LongFast',
          LongFast: { psk: 'AQ==', region: 'US/UT', topic: '2/e/#', channel_num: 8 }
        }
      }
    end

    before do
      PWN::Config::Env[:plugins] ||= {}
      @prev_mesh = PWN::Config::Env.dig(:runtime, :repl, :mesh)
      (PWN::Config::Env[:runtime] ||= {})[:repl] ||= {}
      PWN::Config::Env[:runtime][:repl][:mesh] = mesh_env
      allow(described_class).to receive(:persist_mesh_env).and_return(false)
    end

    after do
      (PWN::Config::Env[:runtime] ||= {})[:repl] ||= {}
      PWN::Config::Env[:runtime][:repl][:mesh] = @prev_mesh if PWN::Config::Env[:plugins].is_a?(Hash)
    end

    it 'intercepts leading-slash pwn-mesh lines locally instead of mesh_send_text' do
      hook = File.read(described_class.method(:add_hooks).source_location.first)
      expect(hook).to match(/pwn_mesh_dispatch_slash!/)
      expect(described_class).to respond_to(:pwn_mesh_dispatch_slash!)
      expect(described_class.pwn_mesh_dispatch_slash!(request: '/help', pry: :fixture)).to eq(true)
      expect(described_class.pwn_mesh_dispatch_slash!(request: 'hello mesh', pry: :fixture)).to eq(false)
    end

    it 'lists and switches named channels without sending them as mesh text' do
      listed = described_class.pwn_mesh_dispatch_slash!(request: '/channel list', pry: :fixture)
      expect(listed).to eq(true)
      expect(described_class.pwn_mesh_dispatch_slash!(request: '/channel LongFast', pry: :fixture)).to eq(true)
      expect(PWN::Config::Env.dig(:runtime, :repl, :mesh)[:channel][:active].to_s).to eq('LongFast')
    end

    it 'lists and switches mqtt serial bluetooth or tcp transports' do
      expect(described_class.pwn_mesh_dispatch_slash!(request: '/transport list', pry: :fixture)).to eq(true)
      expect(described_class.pwn_mesh_dispatch_slash!(request: '/transport serial', pry: :fixture)).to eq(true)
      expect(PWN::Config::Env.dig(:runtime, :repl, :mesh)[:transport].to_s).to eq('serial')
    end

    it 'lists serial devices and applies /device to the active transport' do
      allow(Dir).to receive(:glob).and_return(['/dev/ttyUSB0', '/dev/ttyACM0'])
      expect(described_class.pwn_mesh_dispatch_slash!(request: '/device list', pry: :fixture)).to eq(true)
      PWN::Config::Env.dig(:runtime, :repl, :mesh)[:transport] = 'serial'
      expect(described_class.pwn_mesh_dispatch_slash!(request: '/device /dev/ttyACM0', pry: :fixture)).to eq(true)
      expect(PWN::Config::Env.dig(:runtime, :repl, :mesh)[:serial][:port]).to eq('/dev/ttyACM0')
    end

    it 'completes pwn-mesh slash commands including channel transport and device' do
      hits = described_class.pwn_mesh_complete(target: '/', line: '/')
      %w[/help /back /status /channel /transport /device].each do |cmd|
        expect(hits).to include(cmd)
      end
      hits = described_class.pwn_mesh_complete(target: 'li', line: '/channel li')
      expect(hits).to include('list')
      hits = described_class.pwn_mesh_complete(target: 'Lo', line: '/channel Lo')
      expect(hits).to include('LongFast')
      hits = described_class.pwn_mesh_complete(target: 'ser', line: '/transport ser')
      expect(hits).to include('serial')
      src = command_src
      expect(src).to match(/install_pwn_mesh_completer!/)
    end

    it 'paints slash hits in the mesh TX pane because curses hides the Reline dropdown' do
      expect(described_class).to respond_to(:pwn_mesh_menu_rows)
      expect(described_class.pwn_mesh_menu_rows(line: '/')).to include('/channel', '/transport', '/device')
      expect(described_class.pwn_mesh_menu_rows(line: '/ch')).to include('/channel')
      expect(described_class.pwn_mesh_menu_rows(line: 'hello mesh')).to eq([])
      installer = File.read(described_class.method(:install_pwn_mesh_completer!).source_location.first)
      expect(installer).to match(/Reline\.autocompletion = false/)
    end

    it 'autocompletes pwn-mesh commands in COMPOSE when the line starts with /' do
      win = double('tx', maxx: 80, maxy: 5)
      allow(win).to receive(:erase)
      allow(win).to receive(:setpos)
      allow(win).to receive(:addstr)
      allow(win).to receive(:attron).and_yield
      allow(win).to receive(:attroff)
      allow(win).to receive(:refresh)
      allow(Curses).to receive(:color_pair).and_return(0)
      stub_const('PWN::MeshTxWin', win)
      described_class.send(:mesh_draw_input, text: '/', cursor: 1)
      expect(win).to have_received(:addstr).with(a_string_including('/channel')).at_least(:once)
      expect(win).to have_received(:addstr).with(a_string_including('/msg')).at_least(:once)
      described_class.send(:mesh_draw_input, text: '/ch', cursor: 3)
      expect(win).to have_received(:addstr).with(a_string_including('/channel')).at_least(:once)
    end

    it 'drives channel transport and device lists with a curses menu not a Reline overlay' do
      expect(described_class).to respond_to(:mesh_menu_pick)
      keys = [Curses::KEY_DOWN, 10]
      n = 0
      choice = described_class.mesh_menu_pick(
        title: 'channel',
        items: %w[one two],
        current: 'one',
        getch: proc { keys.fetch(n).tap { n += 1 } }
      )
      expect(choice).to eq('two')
      allow(described_class).to receive(:mesh_menu_pick).and_return('LongFast')
      expect(described_class.pwn_mesh_dispatch_slash!(request: '/channel', pry: :fixture)).to eq(true)
      expect(PWN::Config::Env.dig(:runtime, :repl, :mesh)[:channel][:active].to_s).to eq('LongFast')
      src = command_src
      expect(src).to include('MeshMenuLock')
      expect(src).to include('keypad')
      expect(src).to match(/Curses::KEY_UP/)
    end

    it 'boxes mesh panes, clears submitted input, shows /status, and refreshes the TX prompt' do
      expect(described_class).to respond_to(:mesh_reset_input!)
      described_class.mesh_reset_input!(pry: :fixture)
      expect(PWN.const_get(:MeshTxBlank)).to eq(true)
      src = command_src
      expect(src).to match(/mesh_reset_input!/)
      expect(src).to include('MeshTxBlank')
      expect(src).to include('mesh_box!')
      expect(src).not_to include('rx_header_win = Curses::Window.new(rx_height')
      expect(src).to include('MeshTxEpoch')
      expect(src).to include('mesh_ui_puts')
      expect(src).not_to include('const_set(:MeshTransport, mesh_transport')
    end

    it 'yields TEXT_MESSAGE_APP when portnum is protobuf 1 and keeps every channel PSK' do
      src = command_src
      sub = src[/def (?:self\.)?mesh_subscribe\(opts = \{\}\)(.*?)def (?:self\.)?mesh_send_text/m, 1]
      expect(sub).not_to include("include: 'TEXT_MESSAGE_APP'")
      expect(src).to include('mesh_channel_psks')
      psks = described_class.send(:mesh_channel_psks, env: mesh_env)
      expect(psks).to include(LongFast: 'AQ==')
      expect(described_class.send(:mesh_text_app?, portnum: 1)).to eq(true)
      expect(described_class.send(:mesh_text_app?, portnum: :TEXT_MESSAGE_APP)).to eq(true)
      expect(described_class.send(:mesh_text_app?, portnum: :POSITION_APP)).to eq(false)
    end

    it 'paints integer-portnum text frames into the RX pane' do
      win = double('rx', maxx: 80)
      allow(win).to receive(:attron)
      allow(win).to receive(:attroff)
      allow(win).to receive(:addstr)
      allow(win).to receive(:refresh)
      allow(Curses).to receive(:color_pair).and_return(0)
      %i[MeshRxBodyWin MeshMutex MeshColors MeshLastColor MeshRxState MeshDispatchLock].each do |c|
        PWN.send(:remove_const, c) if PWN.const_defined?(c)
      end
      PWN.const_set(:MeshRxBodyWin, win)
      PWN.const_set(:MeshMutex, Mutex.new)
      PWN.const_set(:MeshColors, [1])
      PWN.const_set(:MeshLastColor, 1)
      PWN.const_set(:MeshRxState, {})
      described_class.send(
        :mesh_handle_rx,
        msg: {
          packet: {
            node_id_from: '!abc',
            node_id_to: '!ffffffff',
            decoded: { portnum: 1, payload: 'hello on channel' }
          }
        }
      )
      expect(win).to have_received(:addstr).at_least(:once)
    ensure
      %i[MeshRxBodyWin MeshMutex MeshColors MeshLastColor MeshRxState MeshDispatchLock].each do |c|
        PWN.send(:remove_const, c) if PWN.const_defined?(c)
      end
    end

    it 'toggle-dispatch-to-pwn-ai is off by default and replies on an encrypted shared channel' do
      expect(mesh_env[:dispatch_to_pwn_ai]).to be_falsey
      hits = described_class.pwn_mesh_complete(target: '/', line: '/')
      expect(hits).to include('/toggle-dispatch-to-pwn-ai')
      expect(described_class.pwn_mesh_dispatch_slash!(request: '/toggle-dispatch-to-pwn-ai', pry: :fixture)).to eq(true)
      expect(PWN::Config::Env.dig(:runtime, :repl, :mesh)[:dispatch_to_pwn_ai]).to eq(true)
      mesh_env[:channel][:LongFast][:psk] = 'cHdu'
      mesh_env[:ai_whitelist] = ['LongFast']
      allow(described_class).to receive(:mesh_ai_session).and_return(id: '20260101_000000_aabbccdd', lease: nil)
      allow(PWN::AI::Agent::Loop).to receive(:run).and_return('ai says hi')
      allow(described_class).to receive(:mesh_send_text)
      allow(Thread).to receive(:new).and_yield
      described_class.send(
        :mesh_maybe_dispatch_to_pwn_ai,
        text: '@ai hello on channel',
        from: '!abc',
        to: '!ffffffff',
        channel_name: 'LongFast'
      )
      expect(PWN::AI::Agent::Loop).to have_received(:run).with(hash_including(request: 'hello on channel', nested: true))
      expect(described_class).to have_received(:mesh_send_text).with(hash_including(to: '!ffffffff', text: 'ai says hi'))
    end

    it 'paints local TX in green with self id and channel name or DM node id' do
      win = double('rx', maxx: 80)
      allow(win).to receive(:attron)
      allow(win).to receive(:attroff)
      allow(win).to receive(:addstr)
      allow(win).to receive(:refresh)
      allow(Curses).to receive(:color_pair).and_return(0)
      %i[MeshRxBodyWin MeshMutex MeshColors MeshLastColor MeshRxState MeshDispatchLock].each do |c|
        PWN.send(:remove_const, c) if PWN.const_defined?(c)
      end
      PWN.const_set(:MeshRxBodyWin, win)
      PWN.const_set(:MeshMutex, Mutex.new)
      PWN.const_set(:MeshColors, [1])
      PWN.const_set(:MeshLastColor, 1)
      PWN.const_set(:MeshRxState, {})
      described_class.send(
        :mesh_handle_rx,
        local: true,
        channel_name: 'LongFast',
        msg: {
          packet: {
            node_id_from: '!00000b0b',
            node_id_to: '!ffffffff',
            decoded: { portnum: 1, payload: 'hello on channel' }
          }
        }
      )
      expect(Curses).to have_received(:color_pair).with(PWN::Runtime::REPL::Mesh.tone(role: :local)).at_least(:once)
      expect(win).to have_received(:addstr).with(a_string_matching(/!00000b0b \(ME\)/)).at_least(:once)
      expect(win).to have_received(:addstr).with(a_string_matching(/LongFast/)).at_least(:once)
      expect(win).not_to have_received(:addstr).with(a_string_matching(/you/))
      described_class.send(
        :mesh_handle_rx,
        local: true,
        msg: {
          packet: {
            node_id_from: '!00000b0b',
            node_id_to: '!aabbccdd',
            decoded: { portnum: 1, payload: 'hello in dm' }
          }
        }
      )
      expect(win).to have_received(:addstr).with(a_string_matching(/!aabbccdd/)).at_least(:once)
    ensure
      %i[MeshRxBodyWin MeshMutex MeshColors MeshLastColor MeshRxState MeshDispatchLock].each do |c|
        PWN.send(:remove_const, c) if PWN.const_defined?(c)
      end
    end
  end
end
