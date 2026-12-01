# frozen_string_literal: true

require 'shellwords'
require 'stringio'
require 'securerandom'

module PWN
  module Runtime
    module REPL
      # Console-owned controller over the existing Swarm persona APIs.
      module AISwarm
        # One cancellable persona job. Model waits can be interrupted; tools finish.
        class JobControl < PWN::AI::Agent::Loop::Steering
          class Stopped < Exception; end # rubocop:disable Lint/InheritException

          def stop
            @stopping = true
            request_model_cancel
            submit('Stop this swarm job.')
          end

          def checkpoint(messages:, phase: :boundary, &block)
            if @stopping
              block&.call
              raise Stopped, 'Swarm job cancelled at a safe boundary; completed work is not undone.'
            end
            super
          end

          def check_stop
            raise Stopped, 'Swarm job cancelled at a safe boundary; completed work is not undone.' if @stopping
          end
        end

        # The UI distinguishes a pause request from arrival at a safe boundary.
        class MissionControl < PWN::AI::Agent::Solve::Control
          attr_reader :observed_pause

          def pause(value)
            @pause_requested = value
            super
          end

          def check_stop
            @observed_pause = @pause_requested == true
            super
          ensure
            @observed_pause = false
          end
        end

        # Parent-side typed control pipe for one namespace-owned job.
        class RemoteControl
          attr_accessor :observed_pause

          def initialize(io)
            @io = io
          end

          def submit(text)
            send_control('submit', text)
          end

          def pause(value)
            send_control('pause', value)
          end

          private

          def send_control(action, value)
            @io.write("#{JSON.generate([action, value])}\n")
          end
        end

        # Session-scoped swarm jobs. Workers never draw the terminal.
        class Controller # rubocop:disable Metrics/ClassLength -- one session-scoped swarm command surface
          MAX_JOBS = 8
          ACTIVE = %w[queued running steering cancelling pause_requested paused].freeze

          def initialize(session_id:)
            @session_id = session_id.to_s
            @mutex = Mutex.new
            @jobs = {}
            @swarm_id = nil
            @closed = false
          end

          def execute(opts = {})
            if (match = opts[:line].to_s.match(%r{\A\s*/swarm[ \t]+mission(?:[ \t](.*))?\z}m))
              return solve([], opts.merge(solve_request: opts.fetch(:solve_request, match[1].to_s)))
            end

            line = opts[:line].to_s.strip
            tokens = Shellwords.split(line)
            tokens.shift if tokens.first == '/swarm'
            command = tokens.shift || 'help'
            dispatch(command, tokens, opts)
          rescue StandardError => e
            { ok: false, error: "#{e.class}: #{e.message}" }
          end

          def snapshot
            @mutex.synchronize do
              {
                swarm_id: @swarm_id,
                jobs: @jobs.values.map do |job|
                  row = Marshal.load(Marshal.dump(job.slice(:id, :agent, :state, :command, :result, :error, :last_tool, :team)))
                  row[:state] = 'paused' if job[:state] == 'pause_requested' && job[:control]&.observed_pause
                  row
                end
              }
            end
          end

          def completion_context
            snap = snapshot
            { swarm_id: snap[:swarm_id], jobs: snap[:jobs], agents: agents }
          end

          def busy?
            snapshot[:jobs].any? { |job| ACTIVE.include?(job[:state]) }
          end

          def roster
            PWN::AI::Agent::Swarm.personas(swarm_id: @swarm_id).map do |name, persona|
              { name: name.to_s, role: persona[:role].to_s, engine: (persona[:engine] || 'inherit').to_s, model: (persona[:model] || 'provider default').to_s }
            end
          end

          # Same configured persona precedence as Solve; local doctor probes only.
          def readiness(opts = {})
            configured = PWN::AI::Agent::Swarm.personas(swarm_id: @swarm_id)
            errors = []
            routes = PWN::AI::Agent::Solve::ROLES.to_h do |role|
              persona = configured[:"solve_#{role}"] || {}
              engine = (persona[:engine] || Thread.current[:pwn_swarm_engine] || PWN::Config::Env.dig(:ai, :active)).to_s
              provider = PWN::Config::Env.dig(:ai, :providers, engine.to_sym) || PWN::Config::Env.dig(:ai, engine.to_sym) || {}
              credentials = [provider[:key], provider.dig(:oauth, :bearer_token), provider.dig(:oauth, :refresh_token)]
              present = engine == 'ollama' || credentials.any? { |value| !value.to_s.strip.empty? && !value.to_s.match?(/\A(?:optional|required)\s*-/) }
              errors << "#{role}: unsupported provider #{engine}; configure ai.active or solve_#{role}.engine" unless PWN::AI::Agent::Loop::ENGINE_MODS.key?(engine.to_sym)
              errors << "#{role}: configure #{engine} credentials first; this view never starts login" unless present
              writer_tools = opts[:worktree] ? ['terminal'] : %w[terminal pwn]
              [role, { engine: engine, model: persona[:model] || provider[:model] || 'provider default', credentials_present: present, toolsets: role == 'protagonist' ? writer_tools : [] }]
            end
            workspace = File.realpath(opts[:workspace] || Dir.pwd)
            errors << 'Workspace must be a writable directory' unless File.directory?(workspace) && File.writable?(workspace)
            required = opts[:worktree] ? %w[sh ruby git] : %w[sh ruby]
            tools = required.to_h { |name| [name, PWN::Setup.send(:which, name: name)] }
            tools.each { |name, path| errors << "Required tool #{name} missing from PATH; inspect pwn setup --check" if path.empty? }
            if opts[:worktree] && !tools['git'].empty?
              tree = PWN::AI::Agent::Solve::Worktree.new(workspace)
              root = tree.git(workspace, 'rev-parse', '--show-toplevel').strip
              errors << 'Worktree workspace must be the Git repository root' unless File.realpath(root) == workspace
              errors << 'Worktree requires a clean checkout including untracked and ignored files; use a clean clone or resolve changes first' unless tree.git(workspace, 'status', '--porcelain', '--untracked-files=all', '--ignored').empty?
            end
            errors << 'rounds must be 1..10' unless Integer(opts.fetch(:rounds, 3)).between?(1, 10)
            errors << 'verification_timeout must be 1..600 seconds' unless Integer(opts.fetch(:verification_timeout, 60)).between?(1, 600)
            errors << 'role_timeout must be 1..600 seconds' unless Integer(opts.fetch(:role_timeout, 300)).between?(1, 600)
            errors << 'Workspace has active swarm writers; wait or cancel before mission launch' if busy?
            { ready: errors.empty?, routes: routes, workspace: workspace, worktree: opts.fetch(:worktree, false), required_tools: tools, rounds: opts.fetch(:rounds, 3),
              verification_timeout: opts.fetch(:verification_timeout, 60), role_timeout: opts.fetch(:role_timeout, 300), model_calls_per_role: 25, errors: errors,
              note: 'Local checks only; endpoint availability and requested task-specific tools are not probed. Execution is not an OS sandbox.' }
          rescue StandardError => e
            { ready: false, routes: routes, workspace: opts[:workspace] || Dir.pwd, errors: ["#{e.class}: #{e.message}"] }
          end

          def cancel_all
            ids = snapshot[:jobs].select { |job| ACTIVE.include?(job[:state]) }.map { |job| job[:id] }
            ids.each { |id| cancel(id) }
            { ok: true, cancelled: ids.length }
          end

          def close
            @closed = true
            cancel_all
            workers.each { |worker| worker.join(30) }
            { ok: true }
          end

          private

          def dispatch(command, tokens, opts)
            case command
            when 'help', 'dashboard' then help_text
            when 'agents' then { ok: true, agents: roster, swarm_id: @swarm_id }
            when 'status' then status(tokens.first)
            when 'create' then create(tokens.join(' '))
            when 'use' then use(tokens.first)
            when 'spawn' then spawn(tokens)
            when 'retire' then retire(tokens.first, continuation: tokens.include?('--continuation'))
            when 'dm' then ask(tokens, opts)
            when 'mission' then solve(tokens, opts)
            when 'debate' then debate(tokens, opts)
            when 'broadcast' then broadcast(tokens, opts)
            when 'tail' then tail(tokens.first)
            when 'steer' then steer(tokens, opts)
            when 'cancel' then cancel(tokens.first)
            when 'pause', 'resume' then pause(tokens.first, command == 'pause')
            else { ok: false, error: "unknown /swarm command: #{command}", hint: help_text[:usage] }
            end
          end

          def help_text
            {
              ok: true,
              usage: '/swarm mission REQUEST|agents|status [JOB]|create [topic]|use ID|spawn NAME ROLE [--engine E --model M --toolsets a,b]|retire NAME [--continuation]|dm NAME REQUEST|debate NAMES TOPIC [--rounds N]|broadcast REQUEST [--names a,b]|tail [N]|steer JOB INSTRUCTION|pause JOB|resume JOB|cancel JOB|all'
            }
          end

          def create(topic)
            return { ok: false, error: 'cannot create a swarm while jobs are active' } if busy?

            created = PWN::AI::Agent::Swarm.create(topic: topic.empty? ? @session_id : topic)
            @mutex.synchronize { @swarm_id = created[:swarm_id] }
            { ok: true, swarm_id: created[:swarm_id] }
          end

          def use(swarm_id)
            return { ok: false, error: 'swarm id required' } unless identifier?(swarm_id)
            return { ok: false, error: 'cannot switch swarm while jobs are active' } if busy?

            @mutex.synchronize { @swarm_id = swarm_id }
            { ok: true, swarm_id: swarm_id }
          end

          def spawn(tokens)
            flags, positional = split_flags(tokens)
            name = positional[0]
            role = positional[1..]&.join(' ')
            return { ok: false, error: 'usage: spawn NAME ROLE [--engine E --model M --toolsets a,b]' } if name.to_s.empty? || role.to_s.empty?
            return { ok: false, error: 'invalid persona name' } unless identifier?(name)

            ensure_swarm
            result = PWN::AI::Agent::Swarm.spawn(
              swarm_id: @swarm_id, name: name, role: role, engine: flags['engine'], model: flags['model'],
              toolsets: flags['toolsets']&.split(','), ephemeral: true
            )
            { ok: true, persona: result[:name], swarm_id: @swarm_id, scope: :swarm }
          end

          def retire(name, continuation: false)
            return { ok: false, error: 'invalid persona name' } unless identifier?(name)

            result = PWN::AI::Agent::Swarm.retire(name: name, swarm_id: @swarm_id, local: true, continuation: continuation)
            { ok: result[:removed], scope: result[:scope], name: name }
          end

          def ask(tokens, opts)
            name = tokens.shift
            request = tokens.join(' ')
            return { ok: false, error: 'usage: dm NAME REQUEST' } if name.to_s.empty? || request.empty?

            start_job(agent: name, command: 'dm', opts: opts, task: { name: name, request: request })
          end

          def solve(tokens, opts)
            request = opts.fetch(:solve_request, tokens.join(' '))
            return { ok: false, error: 'usage: mission REQUEST' } if request.strip.empty?

            start_job(agent: 'team', command: 'mission', opts: opts, task: { request: request })
          end

          def debate(tokens, opts)
            flags, positional = split_flags(tokens)
            names = positional.shift.to_s.split(',')
            topic = positional.join(' ')
            rounds = (flags['rounds'] || 1).to_i
            return { ok: false, error: 'usage: debate NAME,NAME TOPIC [--rounds N]' } if names.length < 2 || topic.empty?
            return { ok: false, error: 'rounds must be between 1 and 10' } unless rounds.between?(1, 10)

            start_job(agent: names.join(','), command: 'debate', opts: opts, task: { names: names, topic: topic, rounds: rounds })
          end

          def broadcast(tokens, opts)
            flags, positional = split_flags(tokens)
            request = positional.join(' ')
            names = flags['names']&.split(',') || agents
            return { ok: false, error: 'usage: broadcast REQUEST [--names a,b]' } if request.empty? || names.empty?

            start_job(agent: names.join(','), command: 'broadcast', opts: opts, task: { names: names, request: request })
          end

          def steer(tokens, opts)
            id = tokens.shift
            instruction = tokens.join(' ')
            job = find_job(id)
            return { ok: false, error: 'job not found' } unless job
            return { ok: false, error: 'instruction required' } if instruction.empty?
            return { ok: false, error: 'job is no longer active' } unless update_active(job, 'steering')

            job[:control].submit(instruction)
            opts[:on_event]&.call(:notice, "Steering #{job[:id]} (#{job[:agent]}): waiting for a safe boundary.")
            { ok: true, job_id: job[:id] }
          end

          def pause(id, paused)
            job = find_job(id)
            return { ok: false, error: 'job not found' } unless job
            return { ok: false, error: 'pause/resume applies to mission jobs only' } unless job[:command] == 'mission'
            return { ok: false, error: 'job is no longer active' } unless update_active(job, paused ? 'pause_requested' : 'running')

            job[:control].pause(paused)
            { ok: true, job_id: id, state: job[:state] }
          end

          def cancel(id)
            return cancel_all if id.nil? || id == 'all'

            job = find_job(id)
            return { ok: false, error: 'job not found' } unless job

            return { ok: false, error: 'job is no longer active' } unless update_active(job, 'cancelling')

            job[:mission].close
            job[:worker]&.join
            update(job, 'cancelled', error: 'Mission cancelled; all owned processes reaped.')
            { ok: true, job_id: job[:id] }
          end

          def status(id)
            jobs = snapshot[:jobs]
            jobs = jobs.select { |job| job[:id] == id } if id
            { ok: true, swarm_id: @swarm_id, jobs: jobs }
          end

          def tail(limit)
            return { ok: false, error: 'no swarm selected' } if @swarm_id.to_s.empty?

            { ok: true, messages: PWN::AI::Agent::Swarm.bus_tail(swarm_id: @swarm_id, limit: (limit || 8).to_i) }
          end

          private_class_method def self.mission_entry(opts = {})
            data = opts[:descriptor]
            controller = new(session_id: data[:session_id])
            controller.instance_variable_set(:@swarm_id, data[:swarm_id])
            controller.send(:mission_child, data[:job], data[:task], data[:options], PWN::AI::Agent::MissionNamespace.io(4), PWN::AI::Agent::MissionNamespace.io(5))
          end

          def mission_child(job, task, opts, writer, commands)
            id = job[:id]
            command = job[:command]
            @child_events = AIConsole::MissionEvents.new(writer, id)
            output = AIConsole::EventIO.new(@child_events)
            $stdout = $stderr = output
            opts[:on_event] = ->(type, text) { @child_events << [:event, [type, text]] }
            opts[:usage_observer] = ->(usage) { @child_events << [:usage, usage] }
            control_class = command == 'mission' ? MissionControl : JobControl
            job[:control] = control_class.new(input: StringIO.new, output: StringIO.new)
            Thread.current[:pwn_steering_input] = job[:control]
            commands_thread = Thread.new do
              commands.each_line do |line|
                action, value = JSON.parse(line)
                job[:control].submit(value) if action == 'submit'
                job[:control].pause(value) if action == 'pause' && command == 'mission'
              end
            end
            snapshot_thread = Thread.new do
              loop do
                @child_events << [:snapshot, { team: job[:team], paused: command == 'mission' && job[:control].observed_pause }]
                sleep 0.05
              end
            end
            begin
              result = mission_operation(command, task, job, opts)
              job[:control].check_stop unless command == 'mission'
              state = command == 'mission' ? result[:status] : 'completed'
              @child_events << [:complete, { state: state, result: summarize(result), team: command == 'mission' ? (job[:team] || {}).merge(result) : nil }]
            rescue JobControl::Stopped, PWN::AI::Agent::Solve::Control::Stopped => e
              @child_events << [:complete, { state: 'cancelled', error: e.message }]
            rescue StandardError => e
              @child_events << [:complete, { state: 'failed', error: "#{e.class}: #{e.message}" }]
            ensure
              commands_thread.kill.join
              snapshot_thread.kill.join
              output.flush
              writer.close
            end
          end

          def mission_operation(command, task, job, opts)
            name = task[:name]
            request = task[:request]
            names = task[:names]
            topic = task[:topic]
            rounds = task[:rounds]
            case command
            when 'dm'
              PWN::AI::Agent::Swarm.ask(name: name, request: request, swarm_id: ensure_swarm, steering: job[:control], usage_observer: opts[:usage_observer], on_tool: tool_callback(job, opts))
            when 'mission'
              PWN::AI::Agent::Swarm.solve(
                request: request, swarm_id: ensure_swarm, steering: job[:control],
                worktree: opts.fetch(:worktree, false), rounds: opts.fetch(:rounds, 3), verification_timeout: opts.fetch(:verification_timeout, 60), role_timeout: opts.fetch(:role_timeout, 300),
                workspace: opts[:workspace], usage_observer: opts[:usage_observer], on_tool: tool_callback(job, opts),
                on_state: ->(state) { @mutex.synchronize { job[:team] = state } }
              )
            when 'debate'
              transcript = []
              rounds.times do
                names.each do |name|
                  request = transcript.empty? ? topic : "#{topic}\n\nPrevious speaker: #{transcript.last}\nRespond, critique, or advance the objective."
                  job[:control].check_stop
                  result = PWN::AI::Agent::Swarm.ask(name: name, request: request, swarm_id: @swarm_id, steering: job[:control], usage_observer: opts[:usage_observer], on_tool: tool_callback(job, opts))
                  transcript << "#{name}: #{result[:reply]}"
                end
              end
              { reply: transcript.join("\n") }
            when 'broadcast'
              replies = names.map do |name|
                job[:control].check_stop
                result = PWN::AI::Agent::Swarm.ask(name: name, request: request, swarm_id: ensure_swarm, steering: job[:control], usage_observer: opts[:usage_observer], on_tool: tool_callback(job, opts))
                "#{name}: #{result[:reply]}"
              end
              { reply: replies.join("\n") }
            end
          end

          def start_job(agent:, command:, opts:, task:)
            return { ok: false, error: 'swarm controller is closed' } if @closed
            return { ok: false, error: 'mission requires exclusive workspace ownership; wait or cancel active jobs' } if (command == 'mission' && busy?) || snapshot[:jobs].any? { |row| row[:command] == 'mission' && ACTIVE.include?(row[:state]) }

            return { ok: false, error: "job limit #{MAX_JOBS} reached" } if busy_count >= MAX_JOBS

            ensure_swarm
            id = SecureRandom.hex(3)
            reader, writer = IO.pipe
            commands, sender = IO.pipe
            job = { id: id, agent: agent, command: command, state: 'queued', sender: sender }
            @mutex.synchronize { @jobs[id] = job }
            on_event = opts[:on_event]
            on_usage = opts[:usage_observer]
            job[:mission] = PWN::AI::Sandbox::MissionProcess.new(
              descriptor: { operation: :swarm, session_id: @session_id, swarm_id: @swarm_id, job: job.slice(:id, :agent, :command), task: task, options: opts.except(:on_event, :usage_observer) },
              fds: { 4 => writer, 5 => commands }
            )
            writer.close
            commands.close
            job[:control] = RemoteControl.new(sender)
            update(job, 'running')
            job[:worker] = Thread.new do
              result = nil
              reader.each_line do |line|
                tag, type, value = JSON.parse(line, symbolize_names: true)
                next unless tag == id && job[:state] != 'cancelling'

                restore_team_maps(value[:team]) if value.is_a?(Hash) && value[:team].is_a?(Hash)
                case type
                when 'complete' then result = value
                when 'event' then on_event&.call(value[0].to_sym, value[1])
                when 'notice' then on_event&.call(:notice, value)
                when 'usage' then on_usage&.call(value)
                when 'snapshot'
                  @mutex.synchronize { job[:team] = value[:team] if value[:team] }
                  job[:control].observed_pause = value[:paused]
                when 'tool' then update(job, job[:state], last_tool: value)
                end
              end
            ensure
              job[:mission].close
              reader.close
              sender.close
              unless job[:state] == 'cancelling'
                result ||= { state: 'failed', error: 'mission process exited without a result' }
                @mutex.synchronize { job[:team] = (job[:team] || {}).merge(result[:team]) } if result[:team]
                update(job, result.fetch(:state), **result.slice(:result, :error))
                on_event&.call(result[:error] ? :warning : :assistant, "#{agent} [#{id}] #{command} #{job[:state]}\n#{result[:result] || result[:error]}")
              end
            end
            job[:worker].report_on_exception = false
            { ok: true, job_id: id, state: 'queued' }
          rescue StandardError => e
            [reader, writer, commands, sender].compact.each { |io| io.close unless io.closed? }
            job&.dig(:mission)&.close
            update(job, 'failed', error: e.message) if job
            { ok: false, error: "Mission not started: #{e.message}" }
          end

          # JSON object member names are strings on wire. Restore data maps whose
          # keys are identifiers or filenames, rather than protocol field names.
          def restore_team_maps(value)
            case value
            when Hash
              value.each do |key, child|
                value[key] = child = child.transform_keys(&:to_s) if %i[roles artifacts dependencies requirements inputs modes].include?(key) && child.is_a?(Hash)
                restore_team_maps(child)
              end
            when Array
              value.each { |child| restore_team_maps(child) }
            end
            value
          end

          def tool_callback(job, opts)
            lambda do |name, args, result|
              if name.to_s == 'thinking'
                opts[:on_event]&.call(:thinking, args.to_s)
                return
              end
              update(job, job[:state], last_tool: name)
              @child_events << [:tool, name] if @child_events
              opts[:on_event]&.call(:tool, "#{job[:agent]} [#{job[:id]}] #{name}\n#{args.inspect}")
              opts[:on_event]&.call(:result, result.to_s)
            end
          end

          def summarize(result)
            return result[:reply].to_s if result.is_a?(Hash) && result[:reply]
            return result[:transcript].map { |row| "#{row[:name]}: #{row[:reply]}" }.join("\n") if result.is_a?(Hash) && result[:transcript]

            result.to_s
          end

          def update(job, state, **outcome)
            clean = outcome.transform_values { |value| PWN::Redaction.redact(value: value.to_s) }
            @mutex.synchronize { job.merge!(clean).merge!(state: state) }
          end

          def update_active(job, state)
            @mutex.synchronize do
              return false unless ACTIVE.include?(job[:state])

              job[:state] = state
            end
          end

          def find_job(id)
            @mutex.synchronize { @jobs[id] }
          end

          def controls
            @mutex.synchronize { @jobs.values.map { |job| job[:control] } }
          end

          def workers
            @mutex.synchronize { @jobs.values.filter_map { |job| job[:worker] } }
          end

          def busy_count
            snapshot[:jobs].count { |job| ACTIVE.include?(job[:state]) }
          end

          def ensure_swarm
            @swarm_id || create('console')[:swarm_id]
          end

          def agents
            roster.map { |row| row[:name] }
          end

          def identifier?(value)
            value.to_s.match?(/\A[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\z/)
          end

          def split_flags(tokens)
            flags = {}
            positional = []
            index = 0
            while index < tokens.length
              token = tokens[index]
              if token == '--'
                positional.concat(tokens[(index + 1)..])
                break
              elsif %w[--engine --model --toolsets --names --rounds].include?(token)
                flags[token.delete_prefix('--')] = tokens[index + 1].to_s
                index += 2
              else
                positional << token
                index += 1
              end
            end
            [flags, positional]
          end
        end

        public_class_method def self.authors
          'AUTHOR(S): 0day Inc. <support@0dayinc.com>'
        end

        public_class_method def self.help
          puts "USAGE:
            # Build a session-scoped controller. Jobs call the existing Swarm APIs.
            controller = #{self}::Controller.new(
              session_id: 'required - console session id'
            )

            # Return module authors.
            #{self}.authors
          "
        end
      end
    end
  end
end
