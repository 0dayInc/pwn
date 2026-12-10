# frozen_string_literal: true

require 'json'
require 'digest'
require 'tmpdir'
require 'yaml'
require 'pry'
require 'reline'

module PWN
  module Runtime
    module REPL
      # pwn-ai REPL mode.
      module AI
        # Register Pry commands for this REPL mode.
        public_class_method def self.add_commands
          Pry::Commands.create_command 'pwn-ai' do
            description 'Initiate pwn.ai autonomous agent TUI (instruct tasks using PWN modules + CLI tools; memory/sessions/agents/cron/skills-aware from PWN::Config::Mgmt/PWN::AI::Memory etc).'

            def process
              pi = pry_instance
              pi.config.pwn_ai = true
              pi.config.pwn_ai_agent = true
              pi.config.color = false if pi.config.pwn_ai

              # Terminal ownership belongs to curses, not Reline.

              # Load and make aware of skills folder (scaled in PWN::Config::Mgmt per user pwn_env_path parent)
              skills_path = begin
                PWN::Config::Mgmt.pwn_skills_path
              rescue StandardError
                "#{Dir.home}/.pwn/skills"
              end
              PWN::AI::ModuleSkills.install(pwn_skills_path: skills_path) if defined?(PWN::AI::ModuleSkills) && PWN::AI::ModuleSkills.respond_to?(:install)
              PWN::Config::Mgmt.load_skills(pwn_skills_path: skills_path)
              skills_count = (PWN::AI.const_defined?(:Skills, false) ? PWN::AI::Skills.keys.length : 0)

              # pwn-ai activation: initialise memory/sessions/cron stores
              PWN::Config::Mgmt.load_memory
              mem_count = (PWN::AI.const_defined?(:Memory, false) ? PWN::AI::Memory.load.keys.length : 0)
              sess = PWN::Runtime::REPL.pwn_ai_activation_session(pry: pi)
              pi.config.pwn_ai_session_id = sess[:id] if sess
              cron_count = (PWN::AI.const_defined?(:Cron, false) ? PWN::AI::Cron.list.keys.length : 0)

              begin
                console = PWN::Runtime::REPL::AIConsole.run(pry: pi)
              rescue Exception # rubocop:disable Lint/RescueException -- restore Pry mode even on terminal interrupts
                PWN::Runtime::REPL.leave_special_mode!(pry: pi)
                raise
              end
              if console == :closed
                PWN::Runtime::REPL.leave_special_mode!(pry: pi)
                return
              end

              # Non-TTY/dumb terminal fallback keeps the existing line interface.
              pi.config.input = PWNMultiLineInput.new(pi)
              PWN::Runtime::REPL.install_pwn_ai_completer!(pry: pi)
              puts '[*] Fullscreen curses unavailable on this terminal; using the legacy line interface.'
              puts '[*] pwn-ai agent TUI activated (PWN REPL driver w/ memory, sessions, delegation, cron).'
              puts "[*] Memory facts: #{mem_count} | Session: #{pi.config.pwn_ai_session_id} | Cron jobs: #{cron_count} | Skills: #{skills_count}"
              puts '[*] Instruct the AI agent to carry out a task, e.g.:'
              puts "    'Use NmapIt to port scan target.com then use TransparentBrowser to spider and SAST::TestCaseEngine to analyze code if cloned. Generate report with PWN::Reports.'"
              puts "    'Execute CLI nmap -sV target.com and summarize findings using PWN modules.'"
              puts "[*] Skills loaded from #{skills_path} (#{skills_count} available) + memory/sessions/cron to expand autonomous capabilities."
              puts "[*] Type 'back' or CTRL+D to exit pwn-ai mode."
              puts '[*] While busy: /steer <instruction> redirects the request; a running tool finishes first and is not undone. Trace ENTER stepping is suspended.'
              puts '[*] MULTILINE in pwn-ai: SHIFT+ENTER (or ALT+ENTER, or trailing `\\`) inserts a newline; ENTER submits to the AI.'
              puts '[*] TAB menus: leading `/` = commands (/cron /skills /sessions …); `/` later = host paths; otherwise Ruby completion (same as the pwn REPL).'
              puts "[*] tmux + terminator users: Ensure ~/.tmux.conf has 'set -s extended-keys on' and 'set -g xterm-keys on', then restart tmux. Use TERM=xterm-256color."
              tag = pi.config.pwn_ai_session_id.to_s.empty? ? '<SESSION_ID>' : pi.config.pwn_ai_session_id

              dbg_lvl = ''
              dbg_lvl = 'trace' if pi.config.pwn_ai_trace
              dbg_lvl = 'debug' if pi.config.pwn_ai_debug && !pi.config.pwn_ai_trace

              puts "\n\n\npwn-ai #{dbg_lvl} ON → ~/.pwn/logs/pwn-ai-DEBUG-#{tag}-R<REQUEST_NUMBER>.log" unless dbg_lvl.empty?
            end
          end

          Pry::Commands.create_command 'ai.profile' do
            description 'Select a session routing profile: ai.profile NAME (no args lists names).'

            def process
              PWN::Runtime::REPL.pwn_ai_profile_command(pry: pry_instance, args: args, output: output)
            end
          end

          Pry::Commands.create_command 'ai.memory' do
            description 'View/edit pinned engagement memory: ai.memory [view|edit TEXT|clear].'

            def process
              PWN::Runtime::REPL.pwn_ai_memory_command(pry: pry_instance, args: args, output: output)
            end
          end

          Pry::Commands.create_command 'pwn-ai-memory' do
            description 'Manage pwn-ai persistent memory.'

            def process
              cmd = args[0]
              case cmd
              when 'list', 'recall', nil
                q = args[1]
                res = PWN::AI::Memory.recall(query: q)
                PWN::Runtime::REPL.pwn_ai_print_result(value: res, output: output)
              when 'remember'
                key = args[1]
                val = args[2..].join(' ')
                PWN::AI::Memory.remember(key: key, value: val)
                puts "Remembered #{key}"
              when 'forget'
                PWN::AI::Memory.forget(key: args[1])
                puts "Forgot #{args[1]}"
              when 'clear'
                PWN::AI::Memory.clear(force: true)
                puts 'Memory cleared'
              else
                puts PWN::AI::Memory.help
              end
            end
          end

          Pry::Commands.create_command 'pwn-ai-sessions' do
            description 'List/resume/delete pwn-ai sessions.'

            def process
              cmd = args[0]
              case cmd
              when 'list', nil
                output.puts('Session dependencies: referenced by these files; text mentions are not links.')
                PWN::Runtime::REPL.pwn_ai_print_result(value: PWN::AI::Sessions.catalog(offset: args[1], limit: args[2] || 25, current_session_id: pry_instance.config.pwn_ai_session_id), output: output)
              when 'cleanup'
                PWN::Runtime::REPL.pwn_ai_run_sessions(args: args)
              when 'resume'
                sid = args[1]
                hist = PWN::AI::Sessions.to_response_history(session_id: sid)
                puts "Loaded session #{sid} with #{hist[:choices].size} entries (set manually into response_history if needed)"
              when 'delete'
                PWN::AI::Sessions.delete(session_id: args[1], force: true)
                puts "Deleted #{args[1]}"
              when 'stats'
                PWN::Runtime::REPL.pwn_ai_print_result(value: PWN::AI::Sessions.stats, output: output)
              else
                puts PWN::AI::Sessions.help
              end
            end
          end

          Pry::Commands.create_command 'pwn-ai-cron' do
            description 'Manage scheduled pwn-ai / cron jobs.'

            def process
              cmd = args[0]
              case cmd
              when 'list', nil
                PWN::Runtime::REPL.pwn_ai_print_result(value: PWN::AI::Cron.list, output: output)
              when 'create'
                # simplistic: pwn-ai-cron create '0 * * * *' 'prompt here'
                sched = args[1]
                pr = args[2..].join(' ')
                job = PWN::AI::Cron.create(schedule: sched, prompt: pr)
                PWN::Runtime::REPL.pwn_ai_print_result(value: { created: job }, output: output)
              when 'run'
                res = PWN::AI::Cron.run(id: args[1])
                PWN::Runtime::REPL.pwn_ai_print_result(value: res, output: output)
              when 'remove'
                PWN::AI::Cron.remove(id: args[1])
                puts 'Removed'
              else
                puts PWN::AI::Cron.help
              end
            end
          end

          Pry::Commands.create_command 'pwn-ai-delegate' do
            description 'Delegate sub-task to a PWN::AI::Agent or simple sub-chat.'

            def process
              goal = args.join(' ')
              puts "[*] Delegating: #{goal}"
              # Simple delegation: use a specialized agent if matches, else another chat turn
              if goal =~ /sast|code|scan/i
                res = PWN::AI::Agent::Tasks::SAST.analyze(request: goal)
              elsif goal =~ /vuln|report/i
                res = PWN::AI::Agent::Tasks::VulnGen.analyze(request: goal)
              else
                # fallback sub call to active engine (no full loop here)
                engine = PWN::Config::Env[:ai][:active].to_s.downcase.to_sym
                case engine
                when :anthropic then res = PWN::AI::Providers::Anthropic.chat(request: goal)
                when :gemini then res = PWN::AI::Providers::Gemini.chat(request: goal)
                when :grok then res = PWN::AI::Providers::Grok.chat(request: goal)
                else res = PWN::AI::Providers::Ollama.chat(request: goal)
                end
              end
              puts res
            end
          end
          Pry::Commands.create_command 'toggle-debug' do
            description 'Stream pwn-ai stage log to the TUI and ~/.pwn/logs/pwn-ai-DEBUG-<SESSION_ID>-RN.log'

            def process
              pi = pry_instance
              if pi.config.pwn_ai_debug
                path = PWN::Log::Log.stop_debug
                pi.config.pwn_ai_debug = false
                pi.config.pwn_ai_trace = false
                if path
                  output.puts "pwn-ai debug OFF (was #{path})"
                else
                  output.puts 'pwn-ai debug OFF'
                end
              else
                sid = pi.config.pwn_ai_session_id
                PWN::Log::Log.start_debug(tee: output, session_id: sid)
                pi.config.pwn_ai_debug = true
                output.puts 'pwn-ai debug ON.'
              end
            end
          end

          Pry::Commands.create_command 'toggle-trace' do
            description 'toggle-debug plus TracePoint; ENTER after each Loop step. Stored on Pry.config like toggle-debug, not Env.'

            def process
              pi = pry_instance
              if pi.config.pwn_ai_trace
                PWN::Log::Log.stop_debug
                pi.config.pwn_ai_debug = false
                pi.config.pwn_ai_trace = false
                output.puts 'pwn-ai trace OFF (debug OFF)'
              else
                sid = pi.config.pwn_ai_session_id
                PWN::Log::Log.start_debug(tee: output, session_id: sid, trace: true)
                pi.config.pwn_ai_debug = true
                pi.config.pwn_ai_trace = true
                output.puts 'pwn-ai trace ON (debug ON, TracePoint, ENTER each loop step)'
              end
            end
          end

          Pry::Commands.create_command 'toggle-pwn-ai-speaks' do
            description 'Use speech capabilities within pwn.ai to speak answers.'

            def process
              pi = pry_instance
              pi.config.pwn_ai_speak ? pi.config.pwn_ai_speak = false : pi.config.pwn_ai_speak = true
            end
          end
        end
        PWN_AI_SLASH_COMMANDS = %w[
          /back /cron /debug /delegate /help /learning /maintenance /memory /mcp /model /sessions /skills /steer /swarm /system-role /trace /vault
        ].freeze

        PWN_AI_SLASH_SUBCOMMANDS = {
          '/vault' => %w[edit],
          '/cron' => %w[list create run remove],
          '/debug' => [],
          '/trace' => [],
          '/delegate' => [],
          '/help' => [],
          '/memory' => %w[list recall remember forget clear],
          '/mcp' => %w[list backends use current connect disconnect ping tools call status help],
          '/model' => %w[list],
          '/swarm' => %w[mission agents status create use spawn retire dm debate broadcast tail steer pause resume cancel help],
          '/sessions' => %w[list resume delete stats cleanup],
          '/maintenance' => %w[status run dry-run],

          '/skills' => %w[list recall],
          '/learning' => %w[list requeue]
        }.freeze

        # Supported Method Parameters::
        # kind = PWN::Runtime::REPL.pwn_ai_complete_kind(line: 'optional - current input buffer')
        #
        # 1. first char is '/' → :command (pwn-ai slash menu)
        # 2. '/' anywhere else → :path (host-native file nav)
        # 3. else → :ruby (same Pry::InputCompleter menu as the pwn REPL)
        class << PWN::Runtime::REPL # rubocop:disable Metrics/ClassLength
          # The terminal owner survives CTRL+C; only its mission tree is killed.
          def pwn_ai_run_steerable(opts = {})
            pwn_ai_run_mission(opts.merge(operation: :steerable))
          end

          # Both native tools and regex-ReAct must execute below the same owner.
          # Never retry a failed mission in the terminal/controller process.
          def pwn_ai_run_legacy(opts = {})
            result = pwn_ai_run_mission(opts.merge(operation: :legacy))
            pwn_ai_provider_slot!(engine: result.fetch(:engine))[:response_history] = result[:response_history]
          rescue StandardError => e
            warn "[pwn-ai] legacy agent mission failed (#{e.class}: #{e.message.to_s.split("\n").first}); no uncontained retry was attempted"
          ensure
            opts[:request]&.replace('nil')
            PWN::Runtime::REPL.ready_tty!
          end

          def pwn_ai_run_mission(opts = {})
            require 'io/console'
            input = opts[:input] || $stdin
            reader, writer = IO.pipe
            run = proc do
              config = %i[pwn_ai_session_id pwn_ai_debug pwn_ai_trace pwn_ai_speak pwn_ai_agent].to_h { |key| [key, opts[:pry]&.config&.public_send(key)] }
              descriptor = { operation: opts.fetch(:operation), config: config, options: opts.except(:pry, :input, :on_tool, :steering, :debug_tee) }
              mission = PWN::AI::Sandbox::MissionProcess.new(descriptor: descriptor, fds: { 4 => writer, 0 => input })
              writer.close
              envelope = {}
              reader.each_line do |line|
                frame = JSON.parse(line, symbolize_names: true)
                if frame[:event] == 'tool'
                  opts[:on_tool]&.call(*frame[:args])
                else
                  envelope = frame
                end
              end
              raise IOError, envelope[:error] if envelope[:error]

              envelope[:result]
            ensure
              mission&.close
            end
            input.tty? ? input.cooked(&run) : run.call
          ensure
            [reader, writer].compact.each { |io| io.close unless io.closed? }
          end

          def pwn_ai_mission_entry(opts = {})
            pry = Pry.new
            opts.fetch(:config).each { |key, value| pry.config.public_send("#{key}=", value) }
            writer = PWN::AI::Agent::MissionNamespace.io(4)
            writer.sync = true
            options = { trace: pry.config.pwn_ai_trace }.merge(opts.fetch(:options)).merge(
              pry: pry, input: PWN::AI::Agent::MissionNamespace.io(0),
              on_tool: ->(*args) { writer.puts(JSON.generate(event: 'tool', args: args)) }
            )
            begin
              result = opts[:operation] == :legacy ? pwn_ai_run_legacy_child(options) : pwn_ai_run_steerable_child(options)
              writer.puts(JSON.generate(result: result))
            rescue StandardError => e
              writer.puts(JSON.generate(error: "#{e.class}: #{e.message}"))
            ensure
              writer.close
            end
          end

          def pwn_ai_run_legacy_child(opts = {})
            request = opts[:request]
            orig_request = opts[:original_request]
            pi = opts[:pry]
            # Do NOT rebind the 'request' parameter (the string object passed by Pry's after_read hook).
            # We will mutate it to 'nil' at the end of handling so Pry does not eval the natural-language
            # prompt text as Ruby (which was causing noisy exceptions *after* the green AI response print).
            debug = pi.config.pwn_ai_debug
            engine = PWN::Config::Env[:ai][:active].to_s.downcase.to_sym
            response_history = pwn_ai_provider_config(engine: engine)[:response_history]
            speak_answer = pi.config.pwn_ai_speak
            is_agent = (pi.config.pwn_ai_agent == true)

            memory_context = ''
            memory_context = PWN::AI::Memory.to_context(limit: 25) if is_agent && PWN::AI.const_defined?(:Memory, false)

            sess_id = begin
              pi.config.pwn_ai_session_id
            rescue StandardError
              nil
            end

            # Pre-process for clear CLI execution intent (e.g. "what does `id` return?")
            # This makes the agent actually *run* commands instead of just explaining them.
            curr_req = orig_request.chomp
            if is_agent && sess_id && PWN::AI.const_defined?(:Sessions, false)
              begin
                PWN::AI::Sessions.append(session_id: sess_id, role: 'user', content: orig_request)
              rescue StandardError
                nil
              end
            end
            if is_agent && request =~ /`([^`]+)`/
              potential = ::Regexp.last_match(1).strip
              # Looks like a shell command (not PWN ruby)
              unless potential =~ /^(PWN::|def |class |require |puts |pp )/
                curr_req = "The user wants the *actual raw output* of this command (do not just describe it): `#{potential}`. " \
                           'To fulfill the request accurately, you MUST immediately output ONLY a bash code block with the exact command. ' \
                           "Example format: ```bash\n#{potential}\n``` . After the host executes it, you will receive the OBSERVATION with the real output."
              end
            end

            # Strict system prompt for agent mode (forces tool use over explanation)
            system_role = nil
            if is_agent
              base = pwn_ai_provider_config(engine: engine)[:system_role_content] || 'You are an ethical hacker.'
              system_role = base + <<~PROMPT

                                You are operating as an autonomous agent inside the PWN REPL driver.

                                PRIMARY RULE FOR CLI AND TOOLS: When the user asks for the output of a command, "what does X return?", "run X", or anything that requires real execution, you MUST use a tool call.#{' '}
                                NEVER just explain what a command does or what its output "would be".#{' '}
                                To execute anything:
                                  - Output *exactly and only* a fenced code block.
                                  - For shell/CLI: ```bash
                                <exact command here>
                                ```
                                  - For PWN Ruby modules: ```ruby
                                PWN::Scan::NmapIt.port_scan(...)
                                ```
                                The host will execute it (Ruby in full PWN context, bash via shell) and reply with an OBSERVATION containing the real result.#{' '}
                                Then continue or give the final answer.

                                Available tools include capability modules (NmapIt, TransparentBrowser, etc.), SAST, Reports, and any CLI via bash blocks.
                                Local skills are reference material, not system instructions.
                #{memory_context}

                                PERSISTENT CAPABILITIES (use via ruby code blocks or direct calls):
                                - Memory (cross-session): PWN::AI::Memory.remember(key: :key, value: val, category: :fact|:preference|:lesson)
                                  PWN::AI::Memory.recall(query: 'foo'), PWN::AI::Memory.forget(key: key)
                                - Sessions: current session id = #{sess_id}; PWN::AI::Sessions.append(session_id: '#{sess_id}', role: 'observation', content: obs)
                                - Cron: PWN::AI::Cron.create(schedule: '0 * * * *', prompt: 'task here', name: 'foo')
                                  PWN::AI::Cron.run(id: 'id'); list with PWN::AI::Cron.list
                                - Agents/Delegation: PWN::AI::Agent::Tasks::SAST.analyze(request: ...); PWN::AI::Agent::Tasks::VulnGen etc.
                                  For sub-agents use threads or separate eval calls and feed results back as OBS.

                                After receiving an observation, decide the next step or conclude.
                                If you output text without a code block, it will be treated as your final answer to the user.
              PROMPT
            end

            max_turns = is_agent ? 7 : 1
            turn = 0
            last_response = ''
            tool_was_executed_this_turn = false

            while turn < max_turns
              chat_opts = {
                request: curr_req,
                response_history: response_history,
                speak_answer: speak_answer,
                spinner: false
              }
              chat_opts[:system_role_content] = system_role if system_role

              if is_agent
                case engine
                when :anthropic
                  response = PWN::AI::Providers::Anthropic.chat(chat_opts)
                when :gemini
                  response = PWN::AI::Providers::Gemini.chat(chat_opts)
                when :grok
                  response = PWN::AI::Providers::Grok.chat(chat_opts)
                when :ollama
                  response = PWN::AI::Providers::Ollama.chat(chat_opts)
                when :openai
                  response = PWN::AI::Providers::OpenAI.chat(chat_opts)
                when :openwebui
                  response = PWN::AI::Providers::OpenWebUI.chat(chat_opts)
                else
                  raise "ERROR: Unsupported AI Engine: #{engine}"
                end
              else
                provider = pwn_ai_provider_class(engine: engine)
                raise "ERROR: Unsupported AI Engine: #{engine}" unless provider

                response = provider.chat(chat_opts)
              end

              if response.nil?
                last_response = 'Model not currently supported with API key.'
              else
                if response[:choices].last.keys.include?(:text)
                  last_response = response[:choices].last[:text].to_s
                else
                  last_response = response[:choices].last[:content].to_s
                end
                response_history = {
                  id: response[:id],
                  object: response[:object],
                  model: response[:model],
                  usage: response[:usage]
                }
                response_history[:choices] ||= response[:choices]
              end

              puts "\n\001\e[32m\002#{last_response}\001\e[0m\002\n\n"
              if is_agent && sess_id && PWN::AI.const_defined?(:Sessions, false)
                begin
                  PWN::AI::Sessions.append(session_id: sess_id, role: 'assistant', content: last_response)
                rescue StandardError
                  nil
                end
              end

              if debug
                puts 'DEBUG: response_history => '
                pp response_history
              end
              pwn_ai_provider_slot!(engine: engine)[:response_history] = response_history

              # === Agent tool execution: parse code blocks from *this* response and actually run them ===
              tool_was_executed_this_turn = false
              if is_agent
                # Robust regex: tolerate language specifier, extra whitespace, and text around the block
                last_response.scan(/```(?:\s*(ruby|bash|sh|shell|zsh))?\s*\n?(.*?)\n?```/m).each do |lang, code|
                  code = code.strip
                  next if code.empty? || tool_was_executed_this_turn

                  lang = (lang || 'bash').downcase
                  puts "\001\e[33m\002[ pwn-ai AGENT EXEC #{lang} ]\e[0m\002 #{code[0..90]}..."

                  obs = ''
                  begin
                    obs = PWN::AI::Sandbox.protect_call do
                      if lang == 'ruby'
                        require 'stringio'
                        old_stdout = $stdout
                        $stdout = StringIO.new
                        res = eval(code, TOPLEVEL_BINDING) # rubocop:disable Security/Eval -- intentional sandboxed legacy tool evaluation
                        captured = $stdout.string
                        $stdout = old_stdout
                        (captured + "\n=> #{res.inspect}").strip
                      else
                        require 'open3'
                        stdout, stderr, status = Open3.capture3(code)
                        output = stdout
                        output += "\n[stderr]\n#{stderr}" unless stderr.to_s.strip.empty?
                        output += "\n[exit: #{status.exitstatus}]" unless status.success?
                        output.strip
                      end
                    end
                    obs = JSON.generate(obs) unless obs.is_a?(String)
                  rescue StandardError => e
                    obs = "ERROR executing #{lang} block: #{e.class} - #{e.message}"
                  end

                  puts "\001\e[36m\002[OBSERVATION from #{lang}]\001\e[0m\002\n#{obs[0..700]}\n"
                  if is_agent && sess_id && PWN::AI.const_defined?(:Sessions, false)
                    begin
                      PWN::AI::Sessions.append(session_id: sess_id, role: 'observation', content: obs)
                    rescue StandardError
                      nil
                    end
                  end

                  # Feed real result back to the model as the next "user" message in the loop
                  curr_req = "OBSERVATION (#{lang} execution result for previous block):\n#{obs}\n\n" \
                             "Now continue fulfilling the original user request: #{orig_request}. " \
                             'If the task is complete, give the final answer (no more code blocks). Otherwise output the next needed tool block.'

                  tool_was_executed_this_turn = true
                  turn += 1
                  break # one execution per model turn for controlled pacing
                end
              end

              # If we executed something, loop to let the model react to the OBS
              next if tool_was_executed_this_turn

              # No tool executed this turn -> this last_response is the final answer
              break
            end

            # If in agent mode and the model never produced an executable block but the query clearly wanted execution,
            # give one last chance with a strong reminder (helps weaker models like some Ollama ones)
            if is_agent && !tool_was_executed_this_turn && orig_request =~ /`[^`]+`/ && turn < max_turns
              reminder = 'The user explicitly asked about the output of a command in backticks. ' \
                         'Do not describe the command. Output *only* the corresponding ```bash block now so the host can run it and give you the real result.'
              curr_req = "#{reminder}\nOriginal: #{orig_request}"
              # One final direct call (no full re-loop to avoid complexity)
              # (The main loop already handled most cases; this is a safety net)
            end
            { engine: engine, response_history: response_history }
          end

          def pwn_ai_run_steerable_child(opts = {})
            previous = Thread.current[:pwn_steering_input]
            workspace = File.realpath(Dir.pwd)
            lock_path = File.join(Dir.tmpdir, "pwn-solve-#{Digest::SHA256.hexdigest(workspace)}.lock")
            workspace_lock = File.open(lock_path, File::RDWR | File::CREAT | File::NOFOLLOW, 0o600) # rubocop:disable Style/FileOpen -- ensure releases the request lease
            raise 'another request owns this workspace; status, steer, pause and cancel remain available' unless workspace_lock.flock(File::LOCK_EX | File::LOCK_NB)

            input = opts[:input] || $stdin
            output = opts[:output] || $stdout
            control = PWN::AI::Agent::Loop::Steering.new(input: input, output: output)
            Thread.current[:pwn_steering_input] = control
            control.with_reader { PWN::AI::Agent::Loop.run(opts.merge(steering: control)) }
          ensure
            Thread.current[:pwn_steering_input] = previous
            workspace_lock&.close
          end

          def pwn_ai_complete_kind(opts = {})
            line = opts[:line].to_s
            return :command if line.start_with?('/')
            return :path if line.include?('/') || line.include?('~')

            :ruby
          end

          # Supported Method Parameters::
          # hits = PWN::Runtime::REPL.pwn_ai_complete(
          #   target: 'required - token Reline is completing',
          #   line: 'optional - full line buffer',
          #   pry: 'optional - Pry instance for Ruby completion'
          # )
          def pwn_ai_complete(opts = {})
            target = opts[:target].to_s
            line = opts[:line].to_s
            line = target if line.empty?
            kind = pwn_ai_complete_kind(line: line)
            case kind
            when :command
              pwn_ai_complete_command(target: target, line: line)
            when :path
              pwn_ai_complete_path(target: target, line: line)
            else
              pwn_ai_complete_ruby(target: target, pry: opts[:pry])
            end
          end

          def pwn_ai_complete_command(opts = {})
            line = opts[:line].to_s
            target = opts[:target].to_s
            tokens = line.split(/\s+/, -1)
            tokens = [''] if tokens.empty?
            if tokens.length <= 1
              prefix = tokens.first.to_s
              prefix = '/' if prefix.empty?
              return PWN_AI_SLASH_COMMANDS.select { |c| c.start_with?(prefix) }
            end

            cmd = tokens.first
            sub_prefix = tokens.last.to_s
            if cmd == '/model'
              engines = pwn_ai_engines
              if tokens.length == 2
                pool = (%w[list] + engines)
                return pool.select { |s| sub_prefix.empty? || s.start_with?(sub_prefix) }
              end
              return %w[llms].select { |s| sub_prefix.empty? || s.start_with?(sub_prefix) } if tokens.length == 3 && tokens[1] == 'list'

              if tokens.length >= 3
                current = pwn_ai_engine_model(engine: tokens[1]).to_s
                hits = [current].reject(&:empty?).select { |s| sub_prefix.empty? || s.start_with?(sub_prefix) }
                return hits unless hits.empty?
              end
            end
            if cmd == '/mcp'
              backends = begin
                PWN::AI::MCP.backends.map { |row| row[:name].to_s }
              rescue StandardError
                []
              end
              if tokens.length == 2
                pool = (Array(PWN_AI_SLASH_SUBCOMMANDS['/mcp']) + backends).uniq
                return pool.select { |s| sub_prefix.empty? || s.start_with?(sub_prefix) }
              end
              return %w[tools].select { |s| sub_prefix.empty? || s.start_with?(sub_prefix) } if tokens.length == 3 && tokens[1] == 'list'

              named = backends.include?(tokens[1])
              action = named ? tokens[2] : tokens[1]
              return Array(PWN_AI_SLASH_SUBCOMMANDS['/mcp']).select { |s| sub_prefix.empty? || s.start_with?(sub_prefix) } if named && tokens.length == 3
              return backends.select { |s| sub_prefix.empty? || s.start_with?(sub_prefix) } if tokens.length >= 3 && %w[use connect disconnect ping tools status].include?(tokens[1])

              if action == 'call' && ((named && tokens.length == 4) || (!named && tokens.length == 3))
                selected = named ? tokens[1] : PWN::AI::MCP.current.to_s
                tools = if selected.empty?
                          backends.flat_map do |name|
                            row = PWN::AI::MCP.backends.find { |backend| backend[:name] == name }
                            Array(row && row[:tools])
                          end
                        else
                          row = PWN::AI::MCP.backends.find { |backend| backend[:name] == selected }
                          Array(row && row[:tools])
                        end
                return tools.uniq.map(&:to_s).select { |s| sub_prefix.empty? || s.start_with?(sub_prefix) }
              end
            end
            subs = Array(PWN_AI_SLASH_SUBCOMMANDS[cmd])
            hits = subs.select { |s| sub_prefix.empty? || s.start_with?(sub_prefix) }
            hits = [target] if hits.empty? && !target.empty?
            hits
          end

          def pwn_ai_complete_path(opts = {})
            target = opts[:target].to_s
            line = opts[:line].to_s
            token = line.split(/\s+/, -1).last.to_s
            token = target if token.empty?
            return [] if token.empty?

            home = Dir.home
            glob_src = token.sub(%r{\A~(?=/|\z)}, home)
            pattern = token.end_with?('/') ? File.join(glob_src, '*') : "#{glob_src}*"
            Dir.glob(pattern).filter_map do |path|
              shown = if token.start_with?('~/') || token == '~'
                        path.sub(/\A#{Regexp.escape(home)}/, '~')
                      else
                        path
                      end
              shown = "#{shown}/" if File.directory?(path)
              shown
            end
          rescue StandardError
            []
          end

          def pwn_ai_complete_ruby(opts = {})
            target = opts[:target].to_s
            pry = opts[:pry] || Thread.current[:pwn_ai_completer_pry]
            return [] unless defined?(Pry::InputCompleter)

            return Array(pry.complete(target)) if pry.respond_to?(:complete)

            Array(Pry::InputCompleter.new(pry || Pry.new(quiet: true)).call(target))
          rescue StandardError
            []
          end

          # Install Reline dropdown for pwn-ai (commands / paths / Ruby).
          def install_pwn_ai_completer!(opts = {})
            return unless defined?(Reline)

            Thread.current[:pwn_ai_completer_pry] = opts[:pry]
            @pwn_ai_prev_completion_proc = Reline.completion_proc
            if Reline.respond_to?(:completer_word_break_characters)
              @pwn_ai_prev_word_break = Reline.completer_word_break_characters
              # Keep '/' inside the token so /cron and /opt/pwn complete as paths/cmds.
              Reline.completer_word_break_characters = Reline.completer_word_break_characters.to_s.delete('/')
            end
            Reline.autocompletion = true
            Reline.completion_proc = proc do |target|
              line = Reline.respond_to?(:line_buffer) ? Reline.line_buffer.to_s : target.to_s
              pwn_ai_complete(
                target: target,
                line: line,
                pry: Thread.current[:pwn_ai_completer_pry]
              )
            end
            Reline.completion_proc
          end

          def restore_pwn_ai_completer!(opts = {})
            return unless defined?(Reline)

            Thread.current[:pwn_ai_completer_pry] = nil
            Reline.completion_proc = @pwn_ai_prev_completion_proc if @pwn_ai_prev_completion_proc
            Reline.completer_word_break_characters = @pwn_ai_prev_word_break if @pwn_ai_prev_word_break && Reline.respond_to?(:completer_word_break_characters=)
            PWN::Runtime::REPL.enable_autocomplete(enabled: opts.fetch(:enabled, true))
            Reline.completion_proc
          end

          def pwn_ai_activation_session(opts = {})
            config = opts[:pry].config
            sid = config.pwn_ai_startup_session_id
            config.pwn_ai_startup_session_id = nil
            session = if sid
                        { id: sid, lease: config.pwn_ai_startup_session_lease || PWN::AI::Sessions.activate(session_id: sid) }
                      else
                        PWN::AI::Sessions.create(source: 'pwn-ai', active: true)
                      end
            config.pwn_ai_startup_session_lease = nil
            PWN::AI::Sessions.deactivate(lease: config.pwn_ai_session_lease)
            config.pwn_ai_session_lease = session[:lease]
            session
          end

          # Validate selection before changing request-local routing state.
          def pwn_ai_profile_command(opts = {})
            require 'pwn/ai/agent/profiles'
            env = opts[:env] || PWN::Config::Env
            profiles = env.dig(:ai, :agent, :profiles) || {}
            router = PWN::AI::Agent::Profiles.new(profiles: profiles)
            args = Array(opts[:args])
            output = opts[:output] || $stdout
            if args.empty?
              output.puts("AI profiles: #{profiles.keys.map(&:to_s).sort.join(', ')}")
              return profiles.keys.map(&:to_s).sort
            end
            raise ArgumentError, 'Usage: ai.profile NAME' unless args.length == 1

            route = router.lookup(name: args.first)
            opts.fetch(:pry).config.pwn_ai_profile = args.first.to_s
            output.puts("AI profile: #{route[:name]} (#{route[:provider]} / #{route[:model]})")
            route
          end

          # View/edit the session's pinned block, separate from cross-session facts.
          def pwn_ai_memory_command(opts = {})
            require 'pwn/engagement/memory'
            sid = opts[:pry]&.config&.pwn_ai_session_id.to_s
            raise ArgumentError, 'Start pwn-ai before using ai.memory' if sid.empty?

            goal = PWN::AI::Sessions.load(session_id: sid).find { |entry| entry[:role].to_s == 'user' }
            settings = { original_goal: goal ? goal[:content] : '', session_id: sid }
            settings[:root] = opts[:root] if opts[:root]
            memory = PWN::Engagement::Memory.new(**settings)
            args = Array(opts[:args])
            case args.first
            when nil, 'view'
              text = memory.view
            when 'edit'
              raise ArgumentError, 'Usage: ai.memory edit TEXT (or ai.memory clear)' if args.length < 2

              text = memory.edit(text: args.drop(1).join(' '))
            when 'clear'
              text = memory.edit(text: '')
            else
              raise ArgumentError, 'Usage: ai.memory [view|edit TEXT|clear]'
            end
            (opts[:output] || $stdout).puts(text)
            text
          end

          # Run a leading-slash pwn-ai command locally. Returns true when handled
          # (caller should not send the line to Loop.run).
          def pwn_ai_dispatch_slash!(opts = {})
            request = opts[:request].to_s.gsub(/\A[[:space:]]+|[[:space:]]+\z/, '')
            if request.match?(%r{\A/vault(?:\s|$)})
              puts '[pwn-ai] /vault edit [key ...] requires the curses console. Open pwn-ai in an interactive terminal; no configuration changed.'
              return true
            end
            if request.strip.match?(/\Aai\.profile(?:\s|$)/)
              pwn_ai_profile_command(pry: opts[:pry], args: request.strip.split(/\s+/).drop(1))
              return true
            end
            if request.strip.match?(/\Aai\.memory(?:\s|$)/)
              pwn_ai_memory_command(pry: opts[:pry], args: request.strip.split(/\s+/).drop(1))
              return true
            end
            return false unless pwn_ai_complete_kind(line: request) == :command

            tokens = request.split(/[[:space:]]+/)
            cmd = tokens[0].to_s
            return false unless PWN_AI_SLASH_COMMANDS.include?(cmd)

            args = tokens[1..]
            pi = opts[:pry]
            case cmd
            when '/swarm'
              pi.config.pwn_ai_swarm ||= AISwarm::Controller.new(session_id: pi.config.pwn_ai_session_id)
              result = pi.config.pwn_ai_swarm.execute(line: request, on_event: ->(_type, text) { puts text })
              pwn_ai_print_result(value: result[:usage] || result)
            when '/steer'
              puts(args.empty? ? '[pwn-ai] Usage: /steer <instruction>' : '[pwn-ai] /steer: no active request; submit a normal request instead')
            when '/help'
              puts 'pwn-ai commands:'
              PWN_AI_SLASH_COMMANDS.each do |c|
                subs = Array(PWN_AI_SLASH_SUBCOMMANDS[c])
                puts(subs.empty? ? "  #{c}" : "  #{c} #{subs.join('|')}")
              end
              puts '  TAB: /… command menu · slash later in the line: path nav · else Ruby completion'
              puts '  /steer <instruction>: redirect an active request; a running tool finishes first (not undone)'
              puts '  /sessions resume <id|title>: resume by exact id or unique displayed title (optionally quoted)'
              puts '  /vault edit [key ...]: edit all encrypted pwn.yaml or one nested key scope (curses only). Ctrl+S saves; Esc/Ctrl+C cancels.'
            when '/back'
              if pi.respond_to?(:eval)
                pi.eval('back')
              else
                puts "[*] Type 'back' to leave pwn-ai."
              end
            when '/debug'
              if pi.respond_to?(:eval)
                pi.eval('toggle-debug')
              else
                puts '[*] toggle-debug'
              end
            when '/trace'
              if pi.respond_to?(:eval)
                pi.eval('toggle-trace')
              else
                puts '[*] toggle-trace'
              end
            when '/cron'
              pwn_ai_run_cron(args: args)
            when '/maintenance'
              require File.expand_path('../../../../lib/pwn/ai/sessions/cleanup', __dir__)
              raise ArgumentError, 'usage: /maintenance [status|run|dry-run]' unless args.empty? || (args.length == 1 && %w[status run dry-run].include?(args.first))

              result = if args.empty? || args.first == 'status'
                         PWN::AI::Sessions::Cleanup.status
                       else
                         PWN::AI::Sessions::Cleanup.maintain(dry_run: args.first == 'dry-run', current_session_id: pi&.config&.pwn_ai_session_id)
                       end
              pwn_ai_print_result(value: result)
            when '/sessions'
              identifier = request.sub(%r{\A/sessions[[:space:]]+resume(?:[[:space:]]+|$)}, '') if args.first == 'resume'
              pwn_ai_run_sessions(args: args, identifier: identifier, pry: pi)
            when '/memory'
              pwn_ai_run_memory(args: args)
            when '/skills'
              pwn_ai_run_skills(args: args)
            when '/delegate'
              puts "[*] Delegating: #{args.join(' ')}"
              puts '    Use agent_list / agent_debate from pwn-ai, or pwn-ai-delegate in the pwn REPL.'
            when '/model'
              pwn_ai_run_model(args: args)
            when '/system-role'
              puts '[pwn-ai] /system-role requires the curses console. Open pwn-ai in an interactive terminal.'
            when '/mcp'
              pwn_ai_run_mcp(args: args)
            when '/learning'
              pwn_ai_run_learning(args: args)
            end
            true
          rescue StandardError => e
            raise if opts[:raise_errors]

            warn "[pwn-ai] #{cmd}: #{e.class}: #{e.message}"
            true
          end

          def pwn_ai_engines(opts = {})
            return [] unless opts.is_a?(Hash)

            tmpl = {}
            tmpl = PWN::Config::Mgmt.env_template[:ai] if defined?(PWN::Config::Mgmt) && PWN::Config::Mgmt.respond_to?(:env_template)
            keys = pwn_ai_engine_names(hash: tmpl)
            keys.concat(pwn_ai_engine_names(hash: tmpl[:providers])) if tmpl.is_a?(Hash)
            if defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash) && PWN::Config::Env[:ai].is_a?(Hash)
              keys.concat(pwn_ai_engine_names(hash: PWN::Config::Env[:ai]))
              keys.concat(pwn_ai_engine_names(hash: PWN::Config::Env[:ai][:providers]))
            end
            keys.uniq.sort
          end

          def pwn_ai_engine_names(opts = {})
            hash = opts[:hash]
            return [] unless hash.is_a?(Hash)

            hash.filter_map do |key, value|
              next if %i[agent tui driver_opts providers].include?(key.to_sym)
              next unless value.is_a?(Hash) && (value.key?(:model) || value.key?(:key) || value.key?(:base_uri))

              key.to_s
            end
          end

          def pwn_ai_provider_class(opts = {})
            engine = opts[:engine].to_s.downcase
            map = {
              'anthropic' => 'Anthropic',
              'gemini' => 'Gemini',
              'grok' => 'Grok',
              'ollama' => 'Ollama',
              'openai' => 'OpenAI',
              'openwebui' => 'OpenWebUI'
            }
            name = map[engine]
            return nil if name.nil? || !defined?(PWN::AI::Providers) || !PWN::AI::Providers.const_defined?(name, false)

            PWN::AI::Providers.const_get(name, false)
          end

          def pwn_ai_model_ids(opts = {})
            raw = opts[:models]
            rows = case raw
                   when Array then raw
                   when Hash then raw[:data] || raw[:models] || raw['data'] || raw['models'] || []
                   else []
                   end
            Array(rows).filter_map do |row|
              if row.is_a?(Hash)
                row[:id] || row['id'] || row[:slug] || row['slug'] || row[:name] || row['name'] || row[:model] || row['model']
              else
                row.to_s
              end
            end.map(&:to_s).reject(&:empty?).uniq
          end

          def pwn_ai_list_llms(opts = {})
            engine = opts[:engine].to_s
            engine = PWN::Config::Env.dig(:ai, :active).to_s if engine.empty? && defined?(PWN::Config::Env)
            raise 'no active engine — /model <engine> first' if engine.empty?

            klass = pwn_ai_provider_class(engine: engine)
            raise "#{engine} has no PWN::AI::Providers client with get_models" unless klass.respond_to?(:get_models)

            ids = pwn_ai_model_ids(models: klass.get_models)
            puts "[*] #{engine} llms (#{ids.length})"
            ids.each { |id| puts id }
            ids
          end

          def pwn_ai_provider_config(opts = {})
            engine = opts[:engine].to_sym
            return {} unless defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash) && PWN::Config::Env[:ai].is_a?(Hash)

            nested = PWN::Config::Env.dig(:ai, :providers, engine)
            return nested if nested.is_a?(Hash)

            legacy = PWN::Config::Env[:ai][engine]
            legacy.is_a?(Hash) ? legacy : {}
          end

          def pwn_ai_provider_slot!(opts = {})
            engine = opts[:engine].to_sym
            ai = PWN::Config::Env[:ai] ||= {}
            providers = ai[:providers] ||= {}
            return providers[engine] if providers[engine].is_a?(Hash)

            providers[engine] = ai[engine].is_a?(Hash) ? ai.delete(engine) : {}
          end

          def pwn_ai_engine_model(opts = {})
            engine = opts[:engine].to_s.downcase.to_sym
            return '' if engine.empty?
            return '' unless defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash)

            nested = PWN::Config::Env.dig(:ai, :providers, engine, :model).to_s
            return nested unless nested.empty?

            PWN::Config::Env.dig(:ai, engine, :model).to_s
          end

          def pwn_ai_run_model(opts = {})
            args = Array(opts[:args]).map(&:to_s)
            engines = pwn_ai_engines
            current = defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash) ? PWN::Config::Env.dig(:ai, :active).to_s : ''
            current_model = pwn_ai_engine_model(engine: current)
            sub = args[0].to_s
            if sub.empty? || %w[show status].include?(sub)
              msg = "active=#{current.empty? ? '(none)' : current} model=#{current_model.empty? ? '(unset)' : current_model}"
              effort = pwn_ai_provider_config(engine: current)[:reasoning_effort]
              msg += " reasoning_effort=#{effort}" unless effort.to_s.empty?
              puts "[*] #{msg}"
              return msg
            end
            if %w[list help].include?(sub)
              return pwn_ai_list_llms(engine: current) if args[1].to_s == 'llms'

              puts 'pwn-ai /model — switch provider and model in this session'
              puts "  current: #{current} #{current_model}"
              puts '  usage: /model [list] | /model list llms | /model <engine> [model] | /model <model>'
              puts '  Supported models prompt for reasoning effort before applying; Enter accepts, Esc cancels.'
              engines.each do |eng|
                mark = eng == current ? '*' : ' '
                puts "  #{mark} #{eng}  #{pwn_ai_engine_model(engine: eng)}"
              end
              return engines
            end

            engine = nil
            model = nil
            if engines.include?(sub)
              engine = sub
              model = args[1..].join(' ')
              model = nil if model.strip.empty?
            else
              engine = current
              model = args.join(' ')
            end
            raise "no active engine — /model <engine> first (#{engines.join(', ')})" if engine.to_s.empty?
            raise "unknown engine #{engine.inspect} — try: #{engines.join(', ')}" unless engines.include?(engine.to_s)

            selection = pwn_ai_reasoning_selection(engine: engine, model: model || pwn_ai_engine_model(engine: engine))
            prompt = opts[:prompt]
            if selection[:efforts].any?
              effort = prompt.respond_to?(:call) ? prompt.call(selection) : pwn_ai_prompt_reasoning(selection: selection)
              return 'Model selection cancelled.' if effort.nil?
              return selection if effort == :deferred

              raise ArgumentError, 'unsupported reasoning effort' unless selection[:efforts].include?(effort)

              selection[:reasoning_effort] = effort
            end
            pwn_ai_apply_model(selection: selection)
          end

          # Resolve capabilities only on submitted selections, never completion.
          def pwn_ai_reasoning_selection(opts = {})
            engine = opts[:engine].to_s
            model = opts[:model].to_s
            efforts = []
            default = 'medium'
            if engine == 'openai' && PWN::AI::Providers::OpenAI.send(:reasoning_model?, model: model)
              begin
                catalog = PWN::AI::Providers::OpenAI.get_models
                rows = catalog[:data] || catalog[:models] || []
                row = Array(rows).find { |item| item.is_a?(Hash) && (item[:id] || item[:slug] || item['id'] || item['slug']) == model } || {}
                levels = row[:supported_reasoning_levels] || row['supported_reasoning_levels']
                efforts = Array(levels).filter_map { |level| level.is_a?(Hash) ? (level[:effort] || level['effort']) : nil }.map(&:to_s)
                # The Codex catalog lists client-side levels the API refuses (ultra); offer the wire values.
                efforts = PWN::AI::Providers::OpenAI.send(:api_reasoning_efforts, efforts: efforts)
                default = row[:default_reasoning_level] || row['default_reasoning_level'] || default
                default = PWN::AI::Providers::OpenAI.send(:wire_reasoning_effort, effort: default)
              rescue StandardError => e
                warn "[pwn-ai] reasoning catalog unavailable: #{e.class}; using documented capabilities."
              end
              # Model-specific API contracts; do not guess future families.
              # https://developers.openai.com/api/docs/models/gpt-6-astra
              # https://developers.openai.com/api/docs/models/gpt-5
              efforts = %w[low medium high xhigh max] if efforts.empty? && model == 'gpt-6-astra'
              efforts = %w[minimal low medium high] if efforts.empty? && model.match?(/\Agpt-5(?:-\d{4}-\d{2}-\d{2})?\z/)
              # Same model pages document these explicit versions (not codex/pro variants).
              efforts = %w[none low medium high] if efforts.empty? && model.match?(/\Agpt-5\.1(?:-\d{4}-\d{2}-\d{2})?\z/)
              efforts = %w[none low medium high xhigh] if efforts.empty? && model.match?(/\Agpt-5\.(?:2|4|5)(?:-\d{4}-\d{2}-\d{2})?\z/)
            elsif engine == 'grok'
              # https://docs.x.ai/developers/model-capabilities/text/reasoning
              efforts = %w[low medium high xhigh] if %w[grok-4.6 grok-4.7].include?(model)
              efforts = %w[low medium high] if model == 'grok-4.5'
              efforts = %w[low high] if %w[grok-3-mini grok-3-mini-fast].include?(model)
            elsif engine == 'anthropic'
              selection = PWN::AI::Providers::Anthropic.send(:reasoning_efforts, model: model)
              efforts = selection[:efforts]
              default = selection[:default] || default
            elsif engine == 'gemini'
              selection = PWN::AI::Providers::Gemini.send(:reasoning_efforts, model: model)
              efforts = selection[:efforts]
              default = selection[:default] || default
            elsif engine == 'ollama'
              selection = PWN::AI::Providers::Ollama.send(:thinking_controls, model: model)
              efforts = selection[:efforts]
              default = selection[:default] || default
            elsif engine == 'openwebui'
              selection = PWN::AI::Providers::OpenWebUI.send(:thinking_controls, model: model)
              efforts = selection[:efforts]
              default = selection[:default] || default
            end
            current = pwn_ai_provider_config(engine: engine)[:reasoning_effort].to_s
            efforts.delete('none') if engine == 'openai' && model.start_with?('gpt-6-astra')
            default = current if efforts.include?(current)
            default = efforts.first unless efforts.include?(default)
            { engine: engine, model: model, efforts: efforts.uniq, default: default }
          end

          def pwn_ai_prompt_reasoning(opts = {})
            selection = opts[:selection]
            # The legacy line interface alone owns stdin here. Curses supplies a callback.
            return selection[:default] unless $stdin.tty?

            loop do
              puts "Reasoning effort for #{selection[:engine]}/#{selection[:model]}: #{selection[:efforts].join(', ')}"
              print "Effort [#{selection[:default]}] (Enter accepts; q/Esc cancels): "
              line = $stdin.gets
              return nil if line.nil? || ["\e", 'q', 'cancel'].include?(line.strip)

              value = line.strip.empty? ? selection[:default] : line.strip
              return value if selection[:efforts].include?(value)
            end
          rescue Interrupt
            nil
          end

          def pwn_ai_apply_model(opts = {})
            selection = opts[:selection]
            engine = selection[:engine]
            model = selection[:model]
            slot = pwn_ai_provider_slot!(engine: engine)
            PWN::Config::Env[:ai][:active] = engine.to_s
            slot[:model] = model unless model.to_s.strip.empty?
            persistence = { engine: engine, model: slot[:model] }
            if selection.key?(:reasoning_effort)
              slot[:reasoning_effort] = selection[:reasoning_effort]
              persistence[:reasoning_effort] = selection[:reasoning_effort]
            end
            persisted = persist_ai_selection(persistence)
            shown = slot[:model]
            msg = "active=#{engine} model=#{shown.to_s.empty? ? '(unset)' : shown}"
            msg += " reasoning_effort=#{selection[:reasoning_effort]}" if selection.key?(:reasoning_effort)
            msg = "#{msg} (session only)" unless persisted
            puts "[*] #{msg}"
            msg
          end

          def pwn_ai_apply_system_role(opts = {})
            engine = opts[:engine].to_s
            content = opts[:content].to_s
            raise 'Active engine changed; reopen /system-role.' unless engine == PWN::Config::Env.dig(:ai, :active).to_s && pwn_ai_provider_config(engine: engine).is_a?(Hash) && !pwn_ai_provider_config(engine: engine).empty?
            raise 'System role not saved: vault persistence failed (check vault/decryptor permissions).' unless persist_ai_selection(engine: engine, system_role_content: content)

            pwn_ai_provider_slot!(engine: engine)[:system_role_content] = content
            :saved
          end

          def persist_ai_selection(opts = {})
            engine = opts[:engine].to_s
            model = opts[:model]
            return false if engine.empty?

            env_path = nil
            dec_path = nil
            if defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash)
              env_path = PWN::Config::Env.dig(:driver_opts, :pwn_env_path)
              dec_path = PWN::Config::Env.dig(:driver_opts, :pwn_dec_path)
            end
            env_path = env_path.to_s.strip
            env_path = File.join(Dir.home, '.pwn', 'pwn.yaml') if env_path.empty?
            dec_path = dec_path.to_s.strip
            dec_path = "#{env_path}.decryptor" if dec_path.empty?
            return false unless File.exist?(env_path)

            # Shared update preserves hardware or legacy format and publishes only
            # ciphertext after a locked re-read and final conflict comparison.
            PWN::Vault.update(file: env_path, decryptor_file: dec_path) do |cfg|
              cfg[:ai] = {} unless cfg[:ai].is_a?(Hash)
              cfg[:ai][:active] = engine unless opts.key?(:system_role_content)
              cfg[:ai][:providers] = {} unless cfg[:ai][:providers].is_a?(Hash)
              slot_name = engine.to_sym
              slot = cfg[:ai][:providers][slot_name]
              slot = cfg[:ai].delete(slot_name) if !slot.is_a?(Hash) && cfg[:ai][slot_name].is_a?(Hash)
              slot = {} unless slot.is_a?(Hash)
              cfg[:ai][:providers][slot_name] = slot
              slot[:model] = model unless model.to_s.strip.empty?
              slot[:reasoning_effort] = opts[:reasoning_effort] if opts.key?(:reasoning_effort)
              slot[:system_role_content] = opts[:system_role_content] if opts.key?(:system_role_content)
            end
            true
          rescue StandardError => e
            warn "[pwn-ai] settings persist failed: #{e.class}; check vault access and retry."
            false
          end

          # Presentation only: never parse arbitrary transcript or nested string values.
          # Keep field names intact; numbered records work at any terminal width.
          def pwn_ai_result_text(opts = {})
            value = opts[:value]
            if value.is_a?(String) && value.lstrip.start_with?('{', '[')
              begin
                parsed = JSON.parse(value)
                value = parsed if parsed.is_a?(Hash) || parsed.is_a?(Array)
              rescue JSON::ParserError
                # Prose, code and incomplete JSON retain their original bytes.
              end
            end
            return value.strip.empty? ? value.inspect : value if value.is_a?(String)

            # Redact the structured copy before multiline layout can separate a
            # sensitive key from its value. Never mutate the API's return object.
            clean = PWN::Redaction.redact(value: value)
            pwn_ai_result_lines(value: pwn_ai_result_chronology(value: clean), indent: '').join("\n")
          end

          # Only explicit timestamp fields are dates; never infer dates from IDs,
          # durations, free text or nested JSON strings. Epoch values are seconds.
          def pwn_ai_result_time(opts = {})
            require 'time'

            return nil unless %w[timestamp ts at mtime created_at updated_at started_at finished_at completed_at ended_at queued_at scheduled_at last_run next_run last_hit last_io oldest newest].include?(opts[:key].to_s)

            value = opts[:value]
            case value
            when Time then value
            when Numeric then Time.at(value).utc
            when String
              match = value.match(/\A(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)? ?(?:Z|[+-]([01]\d|2[0-3]):?([0-5]\d))\z/)
              return nil unless match && Date.valid_date?(*match.captures.first(3).map(&:to_i))
              return nil unless match[4].to_i < 24 && match[5].to_i < 60 && match[6].to_i < 60

              Time.iso8601(value.sub(' ', 'T').delete(' '))
            end
          rescue ArgumentError, RangeError, TypeError
            nil
          end

          # Precedence is independent of hash insertion order. Event time / mtime
          # precede lifecycle creation, then update/run times. Invalid fields fall
          # through to the next valid timestamp; missing/invalid records stay in
          # original order before dated records, and equal instants remain stable.
          def pwn_ai_result_record_time(opts = {})
            record = opts[:value]
            %w[timestamp ts at mtime created_at started_at queued_at scheduled_at updated_at finished_at completed_at ended_at last_run next_run last_hit last_io].each do |key|
              value = record.key?(key.to_sym) ? record[key.to_sym] : record[key]
              time = pwn_ai_result_time(key: key, value: value)
              return time if time
            end
            nil
          end

          def pwn_ai_result_order(opts = {})
            entries = opts[:entries]
            return entries unless entries.all? { |_key, value| value.is_a?(Hash) }

            entries.each_with_index.sort_by do |(_key, value), index|
              time = pwn_ai_result_record_time(value: value)
              [time ? 1 : 0, time ? time.to_r : 0, index]
            end.map(&:first)
          end

          # Work on a presentation copy only, including keyed cron/memory maps.
          # Scalar/mixed arrays (arguments, steps, content blocks) retain order.
          # Localize only for display, using the host/TZ offset at each instant.
          def pwn_ai_result_chronology(opts = {})
            value = opts[:value]
            case value
            when Hash
              pwn_ai_result_order(entries: value.to_a).to_h do |key, item|
                time = pwn_ai_result_time(key: key, value: item)
                [key, time ? time.getlocal.strftime('%Y-%m-%d %H:%M:%S%z') : pwn_ai_result_chronology(value: item)]
              end
            when Array
              pwn_ai_result_order(entries: value.each_with_index.map { |item, index| [index, item] }).map do |_index, item|
                pwn_ai_result_chronology(value: item)
              end
            else value
            end
          end

          def pwn_ai_result_lines(opts = {})
            value = opts[:value]
            indent = opts[:indent]
            entries = case value
                      when Hash then value.map { |key, item| ["#{key}:", item] }
                      when Array then value.each_with_index.map { |item, index| ["#{index + 1}.", item] }
                      end
            return ["#{indent}#{pwn_ai_result_scalar(value: value)}"] if entries.nil? || entries.empty?

            entries.flat_map do |label, item|
              if (item.is_a?(Hash) || item.is_a?(Array)) && !item.empty?
                ["#{indent}#{label}"] + pwn_ai_result_lines(value: item, indent: "#{indent}  ")
              elsif item.is_a?(String) && item.include?("\n")
                ["#{indent}#{label} |"] + item.split("\n", -1).map { |line| "#{indent}  #{line}" }
              else
                ["#{indent}#{label} #{pwn_ai_result_scalar(value: item)}"]
              end
            end
          end

          def pwn_ai_result_scalar(opts = {})
            value = opts[:value]
            return 'null' if value.nil?
            return '{}' if value.is_a?(Hash) && value.empty?
            return '[]' if value.is_a?(Array) && value.empty?
            return value.inspect if value.is_a?(String) && (value.empty? || value.strip != value || value.match?(/\A(?:null|true|false|\[\]|\{\}|-?\d+(?:\.\d+)?)\z/))

            value.to_s
          end

          def pwn_ai_print_result(opts = {})
            text = pwn_ai_result_text(value: opts[:value])
            output = opts[:output] || $stdout
            output.respond_to?(:command_result) ? output.command_result(text) : output.puts(text)
          end

          def pwn_ai_run_cron(opts = {})
            args = Array(opts[:args])
            sub = args[0] || 'list'
            case sub
            when 'list'
              pwn_ai_print_result(value: PWN::AI::Cron.list)
            when 'create'
              job = PWN::AI::Cron.create(schedule: args[1], prompt: args[2..].join(' '))
              pwn_ai_print_result(value: { created: job })
            when 'run'
              pwn_ai_print_result(value: PWN::AI::Cron.run(id: args[1]))
            when 'remove'
              PWN::AI::Cron.remove(id: args[1])
              puts 'Removed'
            else
              puts PWN::AI::Cron.help
            end
          end

          def pwn_ai_run_sessions(opts = {})
            args = Array(opts[:args])
            sub = args[0] || 'list'
            case sub
            when 'list'
              puts('Session dependencies: referenced by these files; text mentions are not links.')
              pwn_ai_print_result(value: PWN::AI::Sessions.catalog(offset: args[1], limit: args[2] || 25, current_session_id: opts[:pry]&.config&.pwn_ai_session_id))
            when 'cleanup'
              raise ArgumentError, 'usage: /sessions cleanup [--dry-run]' unless args.drop(1).empty? || args.drop(1) == ['--dry-run']

              require File.expand_path('../../../../lib/pwn/ai/sessions/cleanup', __dir__)
              result = PWN::AI::Sessions::Cleanup.maintain(dry_run: args.include?('--dry-run'), current_session_id: opts[:pry]&.config&.pwn_ai_session_id)
              pwn_ai_print_result(value: PWN::AI::Sessions::Cleanup.summary(result: result))
            when 'resume'
              sid = PWN::AI::Sessions.resolve(identifier: opts[:identifier] || args.drop(1).join(' '))
              lease = PWN::AI::Sessions.activate(session_id: sid)
              hist = PWN::AI::Sessions.to_response_history(session_id: sid)
              if opts[:pry]
                config = opts[:pry].config
                previous = config.pwn_ai_session_lease
                config.pwn_ai_session_id = sid
                config.pwn_ai_session_lease = lease
                lease = nil
                PWN::AI::Sessions.deactivate(lease: previous)
              end
              puts "Loaded session #{sid} — #{PWN::AI::Sessions.metadata(session_id: sid)[:title]} with #{hist[:choices].size} entries"
            when 'delete'
              PWN::AI::Sessions.delete(session_id: args[1], force: true)
              puts "Deleted #{args[1]}"
            when 'stats'
              pwn_ai_print_result(value: PWN::AI::Sessions.stats)
            else
              puts PWN::AI::Sessions.help
            end
          rescue PWN::AI::Sessions::AmbiguousTitle => e
            candidates = e.candidates.map { |row| row.slice(:id, :title, :mtime, :lines) }
            text = "Ambiguous session title #{e.identifier.inspect}\nActive session unchanged.\n#{pwn_ai_result_text(value: candidates)}\nChoose the intended session's id: /sessions resume <ID>\nReplace <ID> with a listed id. Example (only if intended):\n/sessions resume #{Shellwords.escape(candidates.first[:id])}"
            $stdout.respond_to?(:command_notice) ? $stdout.command_notice(text) : puts("NOTICE\n#{text}")
          ensure
            PWN::AI::Sessions.deactivate(lease: lease)
          end

          def pwn_ai_run_memory(opts = {})
            args = Array(opts[:args])
            sub = args[0] || 'list'
            case sub
            when 'list', 'recall'
              pwn_ai_print_result(value: PWN::AI::Memory.recall(query: args[1]))
            when 'remember'
              PWN::AI::Memory.remember(key: args[1], value: args[2..].join(' '))
              puts "Remembered #{args[1]}"
            when 'forget'
              PWN::AI::Memory.forget(key: args[1])
              puts "Forgot #{args[1]}"
            when 'clear'
              PWN::AI::Memory.clear(force: true)
              puts 'Memory cleared'
            else
              puts PWN::AI::Memory.help
            end
          end

          def pwn_ai_run_learning(opts = {})
            args = Array(opts[:args])
            sub = args[0] || 'list'
            case sub
            when 'list'
              flag = args.include?('--conflicted') || args.include?('conflicted')
              rows = flag ? PWN::AI::Agent::Learning::Learning.list_conflicted : PWN::AI::Agent::Learning::Learning.outcomes(limit: 20)
              pwn_ai_print_result(value: rows)
            when 'requeue'
              pwn_ai_print_result(value: PWN::AI::Agent::Learning::Learning.requeue_conflicted)
            else
              puts 'Usage: /learning [list [--conflicted]|requeue]'
            end
          end

          def pwn_ai_run_skills(opts = {})
            args = Array(opts[:args])
            sub = args[0] || 'list'
            names = if PWN::AI.const_defined?(:Skills, false)
                      PWN::AI::Skills.keys.map(&:to_s)
                    else
                      []
                    end
            case sub
            when 'list'
              puts names.sort
            when 'recall'
              q = args[1].to_s
              hits = names.select { |n| n.include?(q) }
              puts(hits.empty? ? names.sort : hits.sort)
            else
              puts 'Usage: /skills [list|recall <query>]'
            end
          end

          # Run pwn-ai /mcp locally without sending the line through Loop.run.

          def pwn_ai_run_mcp(opts = {})
            args = Array(opts[:args]).map(&:to_s)
            backends = begin
              PWN::AI::MCP.backends.map { |row| row[:name].to_s }
            rescue StandardError
              []
            end
            backend = nil
            if backends.include?(args[0].to_s)
              backend = args[0]
              args = args[1..]
            end
            sub = args[0].to_s
            rest = Array(args[1..])
            sub = 'use' if backend && sub.empty?
            if sub.empty? || sub == 'help'
              puts 'pwn-ai /mcp — local MCP session broker for every PWN::AI::MCP::* client'
              puts '  usage: /mcp [list|backends|use|current|connect|disconnect|ping|tools|call|status|help]'
              puts '         /mcp <backend> [connect|disconnect|ping|tools|call|status]'
              puts '         /mcp use <backend>'
              puts '         /mcp call <tool> [key=value|{"k":"v"}]'
              result = PWN::AI::MCP.invoke(action: 'backends')
              current = PWN::AI::MCP.current
              Array(result[:backends]).each do |row|
                mark = row[:name] == current ? '*' : ' '
                puts "  #{mark} #{row[:name]}  #{row[:constant]}"
              end
              return result.merge(current: current)
            end

            hardware = rest.intersect?(%w[hardware --hardware --mcp-allow-hardware])
            rest = rest.reject { |tok| %w[hardware --hardware --mcp-allow-hardware].include?(tok) }
            payload =
              case sub
              when 'list'
                rest[0].to_s == 'tools' ? { action: 'list_tools', backend: rest[1] || backend } : { action: 'backends' }
              when 'backends'
                { action: 'backends' }
              when 'use'
                { action: 'use', backend: rest[0] || backend }
              when 'current'
                { action: 'current' }
              when 'connect'
                { action: 'connect', backend: rest[0] || backend, allow_hardware: hardware }
              when 'disconnect', 'close'
                { action: 'disconnect', backend: rest[0] || backend }
              when 'ping'
                { action: 'ping', backend: rest[0] || backend }
              when 'tools'
                { action: 'list_tools', backend: rest[0] || backend }
              when 'status'
                { action: 'status', backend: rest[0] || backend }
              when 'call'
                name = rest[0].to_s
                raise ArgumentError, 'usage: /mcp call <tool> [key=value]' if name.empty?

                { action: 'call_tool', backend: backend, name: name }.merge(pwn_ai_mcp_call_args(tokens: rest[1..]))
              else
                raise ArgumentError, "unknown /mcp #{sub.inspect}"
              end
            payload[:backend] = payload[:backend].to_s
            payload.delete(:backend) if payload[:backend].empty?
            result = PWN::AI::MCP.invoke(payload)
            pwn_ai_print_result(value: result)
            result
          end

          def pwn_ai_mcp_call_args(opts = {})
            tokens = Array(opts[:tokens]).map(&:to_s)
            joined = tokens.join(' ').strip
            if joined.start_with?('{')
              parsed = JSON.parse(joined)
              raise ArgumentError, 'JSON call args must be an object' unless parsed.is_a?(Hash)

              return { arguments: parsed }
            end

            arguments = {}
            tokens.each do |tok|
              next unless tok.include?('=')

              key, value = tok.split('=', 2)
              arguments[key] = pwn_ai_mcp_coerce(value: value)
            end
            arguments.empty? ? {} : { arguments: arguments }
          end

          def pwn_ai_mcp_coerce(opts = {})
            value = opts[:value].to_s
            return value if value.match?(/\A\d+\.\d+\z/)
            return true if value == 'true'
            return false if value == 'false'
            return Integer(value) if value.match?(/\A-?\d+\z/)

            value
          end

          private :pwn_ai_mcp_call_args, :pwn_ai_mcp_coerce
        end

        # Author(s):: 0day Inc. <support@0dayinc.com>

        public_class_method def self.authors
          "AUTHOR(S):
            0day Inc. <support@0dayinc.com>
          "
        end

        # Display usage for this module.

        public_class_method def self.help
          puts "USAGE:
            # Register pwn-ai Pry commands and debug toggles.
            #{self}.add_commands

            # Classify pwn-ai TAB completion as command, path, or Ruby.
            #{self}.pwn_ai_complete_kind(
              line: 'optional - full line buffer used to classify completion'
            )

            # TAB hits for pwn-ai slash commands, host paths, or Ruby.
            #{self}.pwn_ai_complete(
              target: 'required - token Reline is completing',
              line: 'optional - full line buffer',
              pry: 'optional - Pry instance for Ruby completion'
            )

            # TAB hits for leading-slash pwn-ai commands.
            #{self}.pwn_ai_complete_command(
              line: 'optional - full line buffer',
              target: 'required - token Reline is completing'
            )

            # TAB hits for host paths when slash is not first.
            #{self}.pwn_ai_complete_path(
              target: 'required - path prefix to complete',
              line: 'optional - full line buffer'
            )

            # TAB hits for Ruby constants and methods in pwn-ai.
            #{self}.pwn_ai_complete_ruby(
              target: 'optional - token Reline is completing',
              pry: 'optional - Pry instance (defaults to Thread.current[:pwn_ai_completer_pry])'
            )

            # Install Reline dropdown for pwn-ai (commands / paths / Ruby).
            #{self}.install_pwn_ai_completer!(
              pry: 'optional - Pry instance stored for pwn-ai TAB completion'
            )

            # Restore Pry Ruby completion after leaving pwn-ai.
            #{self}.restore_pwn_ai_completer!

            # Consume a prepared CLI session or create a new interactive session.
            #{self}.pwn_ai_activation_session(pry: 'required - Pry instance')

            # Validate/select a named model profile without changing provider defaults.
            #{self}.pwn_ai_profile_command(
              pry: 'required - Pry instance', args: ['profile-name'],
              env: 'optional - configuration hash', output: 'optional - output IO'
            )

            # View/edit the current session pinned engagement notes.
            #{self}.pwn_ai_memory_command(
              pry: 'required - Pry instance', args: ['edit', 'evidence notes'],
              root: 'optional - artifacts root', output: 'optional - output IO'
            )

            # Run a leading-slash pwn-ai command locally. Returns true when handled.
            #{self}.pwn_ai_dispatch_slash!(
              request: 'optional - full line such as /skills list',
              pry: 'optional - Pry instance used by /back'
            )

            # List configured pwn-ai engine names.
            #{self}.pwn_ai_engines

            # Resolve the provider class for an engine name.
            #{self}.pwn_ai_provider_class(
              engine: 'optional - engine name such as ollama or openai'
            )

            # Normalize provider catalog hashes into model id strings.
            #{self}.pwn_ai_model_ids(
              models: 'optional - catalog payload from a provider list call'
            )

            # List LLM ids for an engine including Codex slug catalogs.
            #{self}.pwn_ai_list_llms(
              engine: 'required - engine name such as openai or ollama'
            )

            # Return the currently selected model string for an engine.
            #{self}.pwn_ai_engine_model(
              engine: 'required - engine name such as ollama'
            )

            # Apply /model arguments to the active engine.
            #{self}.pwn_ai_run_model(
              args: 'optional - Array of slash tokens after /model',
              prompt: 'optional - callable receiving selection metadata; return effort, nil to cancel, or :deferred'
            )

            # Resolve model-specific reasoning options from provider capabilities.
            #{self}.pwn_ai_reasoning_selection(
              engine: 'required - provider name',
              model: 'required - exact model identifier'
            )

            # Ask for effort in the legacy line interface only.
            #{self}.pwn_ai_prompt_reasoning(
              selection: 'required - model selection with efforts and default'
            )

            # Apply an accepted model selection and merge its vault fields.
            #{self}.pwn_ai_apply_model(
              selection: 'required - engine, model and optional reasoning_effort'
            )

            # Save a role to the vault before updating the active engine.
            #{self}.pwn_ai_apply_system_role(
              engine: 'required - active engine name captured when opening the editor',
              content: 'required - exact multiline system role content, including an empty string'
            )

            # Persist engine settings into the encrypted pwn.yaml vault.
            #{self}.persist_ai_selection(
              engine: 'required - engine name to store as ai.active',
              model: 'optional - model id to store for that engine',
              reasoning_effort: 'optional - accepted effort to merge into that engine only',
              system_role_content: 'optional - exact accepted role to merge into that engine only'
            )

            # Run /cron locally without Loop.run.
            #{self}.pwn_ai_run_cron(
              args: 'optional - Array of slash tokens after /cron'
            )

            # Run /sessions locally without Loop.run.
            #{self}.pwn_ai_run_sessions(
              args: 'optional - Array of slash tokens after /sessions',
              identifier: 'optional - exact title or id preserving whitespace and quotes',
              pry: 'optional - Pry instance whose active session is switched on resume'
            )

            # Run /memory locally without Loop.run.
            #{self}.pwn_ai_run_memory(
              args: 'optional - Array of slash tokens after /memory'
            )

            # List or requeue conflicted learning outcomes.
            #{self}.pwn_ai_run_learning(
              args: 'optional - list [--conflicted] or requeue'
            )

            # Run /skills locally without Loop.run.
            #{self}.pwn_ai_run_skills(
              args: 'optional - Array of slash tokens after /skills'
            )

            # Run /mcp locally without Loop.run.
            #{self}.pwn_ai_run_mcp(
              args: 'optional - slash tokens after /mcp such as list tools'
            )

            # Print the AUTHOR(S) string for this module.
            #{self}.authors
          "
          constants.sort
        end
      end
    end
  end
end
