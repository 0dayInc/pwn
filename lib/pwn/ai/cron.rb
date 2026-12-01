# frozen_string_literal: true

require 'yaml'
require 'fileutils'
require 'time'
require 'date'
require 'securerandom'
require 'rbconfig'
require 'shellwords'
require 'open3'
require 'etc'

module PWN
  module AI
    # PWN::AI::Cron provides cron / scheduled task management for the pwn-ai agent.
    # Jobs are defined in ~/.pwn/cron/jobs.yml and can be triggered by system
    # cron, manual run, or from within pwn-ai agent loops.
    #
    # Each job can contain a prompt (for pwn-ai), a ruby script snippet, or
    # reference to external script. Delivery can be 'log' (default), 'email', etc.
    # (email would require additional plugins).
    module Cron
      CRON_DIR = if ENV['PWN_CRON_DIR'].to_s.strip.empty?
                   File.join(Dir.home, '.pwn', 'cron')
                 else
                   ENV.fetch('PWN_CRON_DIR', nil)
                 end
      JOBS_FILE = File.join(CRON_DIR, 'jobs.yml')

      # Supported Method Parameters::
      #   dir = PWN::AI::Cron.cron_dir
      public_class_method def self.cron_dir
        FileUtils.mkdir_p(CRON_DIR)
        CRON_DIR
      end

      # Supported Method Parameters::
      #   jobs = PWN::AI::Cron.list
      public_class_method def self.list
        load_jobs
      end

      # Supported Method Parameters::
      #   job = PWN::AI::Cron.create(
      #     name: 'optional',
      #     schedule: 'required e.g. "0 * * * *" or "30m" or "every 2h"',
      #     prompt: 'optional - pwn-ai prompt to run',
      #     ruby: 'optional - ruby snippet to eval',
      #     script: 'optional - path to external script',
      #     delivery: 'log|stdout (default log)',
      #     enabled: true
      #   )
      public_class_method def self.create(opts = {})
        return with_registry_lock { create(opts) } unless registry_owned?

        jobs = load_jobs
        id = SecureRandom.hex(6)
        name = opts[:name] || "job-#{id}"
        job = {
          id: id,
          name: name,
          schedule: opts[:schedule] || '0 * * * *',
          prompt: opts[:prompt],
          ruby: opts[:ruby],
          script: opts[:script],
          delivery: opts[:delivery] || 'log',
          enabled: opts.fetch(:enabled, true),
          created_at: Time.now.utc.iso8601,
          last_run: nil,
          last_status: nil
        }
        jobs[id] = job
        save_jobs(jobs: jobs)

        # Optionally install a crontab entry (user must have permission)
        install_crontab_entry(job: job) if opts[:install_crontab]
        sync_one_job(job: job) if cron_enabled? && !opts[:install_crontab] && opts.fetch(:sync_native, true)

        job
      end

      # Supported Method Parameters::
      #   PWN::AI::Cron.run(id: 'required or name')
      #   Executes the job (for pwn-ai prompt it will use current active AI engine
      #   via PWN::AI::Providers::* but without full REPL hook unless in pwn-ai).
      public_class_method def self.run(opts = {})
        id = opts[:id].to_s
        jobs = load_jobs
        job = jobs[id] || jobs.values.find { |j| j[:name] == id || j[:id] == id }
        raise "Job #{id} not found" unless job
        return { skipped: true, reason: :housekeeping_internal_only, status: 'skipped' } if native_execution? && housekeeping_job?(job: job)

        start = Time.now
        result = nil
        status = 'success'

        begin
          if job[:prompt]
            engine = begin
              PWN::Config::Env[:ai][:active].to_s.downcase.to_sym
            rescue StandardError
              :grok
            end
            case engine
            when :grok
              result = PWN::AI::Providers::Grok.chat(request: job[:prompt], spinner: false)
            when :ollama
              result = PWN::AI::Providers::Ollama.chat(request: job[:prompt], spinner: false)
            when :openai
              result = PWN::AI::Providers::OpenAI.chat(request: job[:prompt], spinner: false)
            when :anthropic
              result = PWN::AI::Providers::Anthropic.chat(request: job[:prompt], spinner: false)
            when :gemini
              result = PWN::AI::Providers::Gemini.chat(request: job[:prompt], spinner: false)
            when :openwebui
              result = PWN::AI::Providers::OpenWebUI.chat(request: job[:prompt], spinner: false)
            else
              raise ArgumentError, "Unsupported cron AI engine: #{engine}"
            end
            result = begin
              result[:choices].last[:content]
            rescue StandardError
              result.to_s
            end
          elsif job[:ruby]
            result = eval(job[:ruby], TOPLEVEL_BINDING) # rubocop:disable Security/Eval
          elsif job[:script] && !job[:script].to_s.empty? && File.exist?(script = File.absolute_path(job[:script].to_s))
            result, process_status = Open3.capture2e([script, script])
            status = 'error' unless process_status.success?
          else
            result = 'No prompt/ruby/script defined'
          end

          if job[:delivery] == 'log'
            log_path = File.join(cron_dir, "#{job[:id]}.log")
            File.open(log_path, 'a') do |f|
              f.puts("[#{Time.now}] RUN #{job[:name]} (#{job[:id]})\n#{result}\n---")
            end
          end
        rescue StandardError => e
          status = 'error'
          result = "ERROR: #{e.class} - #{e.message}\n#{e.backtrace.first(5).join("\n")}"
        end

        job[:last_run] = Time.now.utc.iso8601
        job[:last_status] = status
        with_registry_lock do
          current = load_jobs
          if current.key?(job[:id])
            current[job[:id]][:last_run] = job[:last_run]
            current[job[:id]][:last_status] = status
            save_jobs(jobs: current)
          end
        end

        { job: job, result: result, duration: Time.now - start, status: status }
      end

      # Supported Method Parameters::
      #   PWN::AI::Cron.remove(id:, sync_native: false)
      public_class_method def self.remove(opts = {})
        return with_registry_lock { remove(opts) } unless registry_owned?

        id = opts[:id].to_s
        jobs = load_jobs
        gone = jobs.delete(id)
        save_jobs(jobs: jobs)
        remove_native_job(job: gone) if gone && opts.fetch(:sync_native, true)
        true
      end

      # Supported Method Parameters::
      #   PWN::AI::Cron.enable/disable(id:)
      public_class_method def self.enable(opts = {})
        toggle(id: opts[:id], enabled: true)
      end

      public_class_method def self.disable(opts = {})
        toggle(id: opts[:id], enabled: false)
      end

      # Install a crontab line that invokes this job via pwn
      # (assumes /opt/pwn and the active rvm ruby@pwn gemset - user can edit crontab)
      public_class_method def self.install_crontab_entry(opts = {})
        install_native_job(opts.merge(backend: :crontab))
      end

      private_class_method def self.load_jobs
        FileUtils.mkdir_p(cron_dir)
        path = jobs_file
        return {} unless File.exist?(path)

        raw = YAML.safe_load_file(
          path,
          permitted_classes: [Symbol, Time],
          symbolize_names: true
        ) || {}
        # Normalize outer job-id keys to String (create() uses String ids;
        # symbolize_names would otherwise turn them into Symbols on reload
        # and break jobs[id] / jobs.delete(id) / toggle lookups).
        raw.each_with_object({}) { |(k, v), h| h[k.to_s] = v }
      rescue StandardError => e
        raise IOError, "Cron registry unreadable (#{e.class}); refusing an empty replacement"
      end

      # A permanent inode coordinates registry writers, never job execution.
      private_class_method def self.with_registry_lock
        return yield if registry_owned?

        owner = Thread.current[:pwn_cron_registry_owner]
        File.open(File.join(cron_dir, '.jobs.write.lock'), File::RDWR | File::CREAT | File::NOFOLLOW, 0o600) do |file|
          file.flock(File::LOCK_EX)
          begin
            Thread.current[:pwn_cron_registry_owner] = [Process.pid, Thread.current, jobs_file]
            yield
          ensure
            Thread.current[:pwn_cron_registry_owner] = owner
          end
        end
      end

      private_class_method def self.registry_owned?
        Thread.current[:pwn_cron_registry_owner] == [Process.pid, Thread.current, jobs_file]
      end

      private_class_method def self.save_jobs(opts = {})
        jobs = opts[:jobs] ||= {}
        temporary = "#{jobs_file}.#{SecureRandom.hex(8)}.tmp"
        begin
          File.open(temporary, File::WRONLY | File::CREAT | File::EXCL, 0o600) do |file|
            file.write(YAML.dump(jobs))
            file.flush
            file.fsync
          end
          File.rename(temporary, jobs_file)
          File.open(cron_dir, File::RDONLY, &:fsync)
        ensure
          FileUtils.rm_f(temporary)
        end
      end

      private_class_method def self.toggle(opts = {})
        return with_registry_lock { toggle(opts) } unless registry_owned?

        id = opts[:id].to_s
        enabled = opts[:enabled]
        jobs = load_jobs
        if jobs[id]
          jobs[id][:enabled] = enabled
          save_jobs(jobs: jobs)
          sync_one_job(job: jobs[id])
        end
        jobs[id]
      end

      private_class_method def self.native_execution?
        return true if ENV['PWN_CRON_NATIVE'] == '1'

        # An interactive terminal may inherit INVOCATION_ID; only PWN scheduler
        # cgroups identify legacy units that predate the explicit marker.
        File.read('/proc/self/cgroup').match?(%r{/pwn-cron-(?:worker|j[^/]+)\.service(?:/|$)})
      rescue Errno::ENOENT, Errno::EACCES
        false
      end

      # Housekeeping is owned exclusively by the portable worker/manual commands.
      private_class_method def self.housekeeping_job?(opts = {})
        job = opts[:job]
        return false unless job.is_a?(Hash)

        %w[session_cleanup learning_consolidate_nightly pwn_stores_lean_nightly].include?(job[:name].to_s) ||
          [job[:ruby], job[:script]].any? { |payload| payload.to_s.match?(/Sessions::Cleanup|session_cleanup\.rb/) }
      end

      private_class_method def self.sync_one_job(opts = {})
        job = opts[:job]
        return unless job.is_a?(Hash)
        return if housekeeping_job?(job: job)

        if job[:enabled] && cron_enabled?
          install_native_job(job: job)
        else
          remove_native_job(job: job)
        end
      rescue StandardError => e
        warn("[PWN::AI::Cron] sync_one_job failed: #{e.class}: #{e.message}")
        nil
      end

      # Supported Method Parameters::
      #   PWN::AI::Cron.install_defaults
      # Fresh installs seed one internal housekeeping coordinator. Existing
      # schedules are preserved, not automatically merged or re-enabled.
      # Curriculum templates below require explicit create; installation and
      # migration never seed them, including after operator deletion.
      CURRICULUM_JOBS = [
        {
          name: 'curriculum_practice_nightly',
          schedule: '0 3 * * *',
          ruby: 'PWN::AI::Agent::Learning::Curriculum.practice(limit: 3) if defined?(PWN::AI::Agent::Learning::Curriculum)',
          enabled: false
        },
        {
          name: 'curriculum_train_weekly',
          schedule: '0 4 * * 0',
          ruby: 'PWN::AI::Agent::Learning::Curriculum.train_and_gate(dry_run: true) if defined?(PWN::AI::Agent::Learning::Curriculum)',
          enabled: false
        },
        {
          name: 'curriculum_offline_judge',
          schedule: '30 3 * * *',
          ruby: 'PWN::AI::Agent::Learning::Curriculum.offline_judge(since_hours: 24) if defined?(PWN::AI::Agent::Learning::Curriculum)',
          aliases: %w[offline_judge_nightly],
          enabled: false
        }
      ].freeze

      DEFAULT_JOBS = [
        {
          name: 'session_cleanup',
          schedule: '45 3 * * *',
          ruby: "require File.join(PWN::AI::Cron.cron_dir, 'session_cleanup.rb'); PWN::AI::Sessions::Cleanup.coordinate(dry_run: false)",
          enabled: true
        }
      ].freeze

      public_class_method def self.install_defaults
        return with_registry_lock { install_defaults } unless registry_owned?

        install_default_payloads
        require 'pwn/ai/sessions/cleanup'
        PWN::AI::Sessions::Cleanup.install(root: File.dirname(cron_dir))
        jobs = load_jobs
        names = jobs.values.map { |j| j[:name].to_s }
        seeded = []

        DEFAULT_JOBS.each do |spec|
          aliases = Array(spec[:aliases]).map(&:to_s)
          known = [spec[:name].to_s, *aliases]
          next if names.intersect?(known)

          seeded << create(
            name: spec[:name],
            schedule: spec[:schedule],
            ruby: default_payload(spec: spec),
            delivery: 'log',
            sync_native: false,
            enabled: spec.fetch(:enabled, true)
          )
          names << spec[:name].to_s
        end

        PWN::AI::Sessions::Cleanup.request_background(root: File.dirname(cron_dir))
        seeded
      rescue StandardError => e
        warn("[PWN::AI::Cron] install_defaults failed: #{e.class}: #{e.message}")
        []
      end

      # Refresh only managed payloads; never overwrite an operator's custom helper.
      private_class_method def self.install_default_payloads
        source = File.expand_path('sessions/cleanup.rb', __dir__)
        target = File.join(cron_dir, 'session_cleanup.rb')
        raise 'Refusing symlinked cron payload' if File.symlink?(target)
        return if File.exist?(target) && !File.read(target).include?('# PWN managed default: session_cleanup v')
        return if File.file?(target) && File.binread(target) == File.binread(source)

        temporary = "#{target}.#{SecureRandom.hex(8)}.tmp"
        begin
          File.open(temporary, File::WRONLY | File::CREAT | File::EXCL, 0o600) { |file| file.write(File.binread(source)) }
          File.rename(temporary, target)
        ensure
          FileUtils.rm_f(temporary)
        end
      end

      # First-run catch-up must not delete anything at registration time.
      private_class_method def self.default_payload(opts = {})
        spec = opts[:spec]
        return spec[:ruby] unless spec[:name] == 'session_cleanup'

        slot = Time.at(((Time.now.to_i / 60) + 1) * 60)
        slot += 60 until slot.hour == 3 && slot.min == 45
        payload = spec[:ruby]
        payload = payload.sub('Sessions::Cleanup.coordinate(', 'Sessions::Cleanup.maintain(') if load_jobs.values.any? { |job| %w[learning_consolidate_nightly pwn_stores_lean_nightly].include?(job[:name]) }
        "if Time.now.to_i < #{slot.to_i}; { deferred: true, deleted: 0 }; else; #{payload}; end"
      end

      # ------------------------------------------------------------------
      # In-process scheduler. System crontab is optional (install_crontab)
      # and install_defaults never writes it, so last_run only moves when
      # something ticks jobs.yml. The worker is that something: poll once
      # or loop, fire due enabled jobs via PWN::AI::Cron.run, and stay alive
      # behind a pidfile so `pwn setup` can start / restart it.
      #
      # Spawned workers honor PWN_CRON_DIR so tests can sandbox the daemon
      # without touching the operator's real ~/.pwn/cron.
      # ------------------------------------------------------------------

      DEFAULT_INTERVAL = 60
      DEFAULT_LOCK_STALE = 7_200

      # Supported Method Parameters::
      #   PWN::AI::Cron.jobs_file / PWN::AI::Cron.pid_file / PWN::AI::Cron.worker_log
      # Runtime paths follow cron_dir (and therefore a stubbed CRON_DIR).
      public_class_method def self.jobs_file
        File.join(cron_dir, 'jobs.yml')
      end

      public_class_method def self.pid_file
        File.join(cron_dir, 'worker.pid')
      end

      public_class_method def self.worker_log
        File.join(cron_dir, 'worker.log')
      end

      # Kept for callers / older snippets. Prefer the methods above.
      PID_FILE = File.join(CRON_DIR, 'worker.pid')
      WORKER_LOG = File.join(CRON_DIR, 'worker.log')

      # Supported Method Parameters::
      #   PWN::AI::Cron.due?(
      #     schedule: 'required - 5-field cron or relative ("30m", "every 2h")',
      #     last_run: 'optional - Time / iso8601 / nil',
      #     now:      'optional - Time (default Time.now)'
      #   )
      public_class_method def self.due?(opts = {})
        schedule = opts[:schedule].to_s.strip
        return false if schedule.empty?

        now = opts[:now] || Time.now
        last = parse_time(value: opts[:last_run])

        if (secs = relative_seconds(schedule: schedule))
          return true if last.nil?

          return (now - last) >= secs
        end

        fields = schedule.split
        return false unless fields.length == 5
        return false unless [[0, 59], [0, 23], [1, 31], [1, 12], [0, 7]].each_with_index.all? do |(min, max), index|
          cron_field_valid?(expr: fields[index], min: min, max: max)
        end

        prev = last || (now - (24 * 60 * 60))
        # Walk minute-aligned slots from the minute AFTER last_run
        # (or the last 24h if never run) up to `now`.
        t = Time.at(((prev.to_i / 60) + 1) * 60)
        limit = Time.at((now.to_i / 60) * 60)

        while t <= limit
          if cron_date_match?(fields: fields, time: t)
            return true if cron_match?(fields: fields, time: t)

            t += 60
          else
            day = t.to_date.next_day
            t = Time.local(day.year, day.month, day.day)
          end
        end
        false
      rescue StandardError
        false
      end

      # Supported Method Parameters::
      #   PWN::AI::Cron.due_jobs(now: Time)
      public_class_method def self.due_jobs(opts = {})
        now = opts[:now] || Time.now
        load_jobs.each_with_object({}) do |(id, job), acc|
          next unless job.is_a?(Hash)
          next unless job[:enabled]
          next if native_execution? && housekeeping_job?(job: job)
          next unless due?(schedule: job[:schedule], last_run: job[:last_run], now: now)

          acc[id] = job
        end
      end

      # Supported Method Parameters::
      #   PWN::AI::Cron.run_due(now: Time, jobs: optional Hash)
      # Fires every currently-due enabled job via run(). Returns the list
      # of {id:, status:, duration:} hashes (empty when nothing is due).
      public_class_method def self.run_due(opts = {})
        now = opts[:now] || Time.now
        jobs = opts[:jobs] || due_jobs(now: now)
        jobs.map do |id, _job|
          res = run(id: id)
          { id: id, status: res[:status], duration: res[:duration] }
        rescue StandardError => e
          { id: id, status: 'error', error: "#{e.class}: #{e.message}" }
        end
      end

      # Supported Method Parameters::
      #   PWN::AI::Cron.worker_status
      public_class_method def self.worker_status
        pid = read_pid
        running = pid && process_alive?(pid: pid)
        {
          running: running ? true : false,
          pid: running ? pid : nil,
          pid_file: pid_file,
          log: worker_log
        }
      end

      # Supported Method Parameters::
      #   PWN::AI::Cron.start_worker(
      #     interval: 60,
      #     foreground: false,
      #     restart: true
      #   )
      # Idempotent. With restart:true (default) a live worker is replaced
      # so `pwn setup` always leaves a current worker running.
      public_class_method def self.start_worker(opts = {})
        interval = (opts[:interval] || DEFAULT_INTERVAL).to_i
        interval = DEFAULT_INTERVAL if interval <= 0
        foreground = opts[:foreground] ? true : false
        restart = opts.fetch(:restart, true)

        st = worker_status
        return { started: false, already_running: true, pid: st[:pid], interval: interval } if st[:running] && !restart && !foreground

        stop_worker if st[:running] && (restart || foreground)

        if foreground
          write_pid(pid: Process.pid)
          begin
            worker_loop(interval: interval)
          ensure
            clear_pid(pid: Process.pid)
          end
          return { started: true, pid: Process.pid, foreground: true, interval: interval }
        end

        FileUtils.mkdir_p(cron_dir)
        spawn_env = ENV.to_h.merge('PWN_CRON_DIR' => cron_dir.to_s)
        pid = Process.spawn(
          spawn_env,
          RbConfig.ruby,
          '-I', File.expand_path('../..', __dir__),
          '-e', worker_spawn_snippet(interval: interval),
          %i[out err] => [worker_log, 'a'],
          in: File::NULL,
          pgroup: !windows?
        )
        Process.detach(pid)

        # The child writes the pidfile; wait briefly.
        waited = 0
        live = nil
        while waited < 50
          live = read_pid
          break if live && process_alive?(pid: live)

          sleep 0.1
          waited += 1
        end
        {
          started: !live.nil? && process_alive?(pid: live),
          pid: live,
          spawn_pid: pid,
          interval: interval,
          log: worker_log,
          pid_file: pid_file
        }
      end

      # Supported Method Parameters::
      #   PWN::AI::Cron.stop_worker
      public_class_method def self.stop_worker
        pid = read_pid
        killed = false
        if pid && process_alive?(pid: pid)
          begin
            Process.kill('TERM', pid)
            20.times do
              break unless process_alive?(pid: pid)

              sleep 0.05
            end
            Process.kill('KILL', pid) if process_alive?(pid: pid)
            killed = true
          rescue Errno::ESRCH, Errno::EPERM
            nil
          rescue StandardError
            windows_taskkill(pid: pid) if windows?
          end
        end
        FileUtils.rm_f(pid_file)
        { stopped: true, pid: pid, killed: killed }
      end

      # Single tick used by the loop AND by tests (no sleep).
      public_class_method def self.tick(opts = {})
        results = run_due(now: opts[:now] || Time.now)
        return results if native_execution?

        require 'pwn/ai/sessions/cleanup'
        background = PWN::AI::Sessions::Cleanup.background_request(root: File.dirname(cron_dir)) do
          job = load_jobs.values.find { |entry| entry[:name] == 'session_cleanup' && entry[:enabled] }
          results.find { |entry| entry[:id] == job[:id] } || run(id: job[:id]).merge(id: job[:id]) if job
        end
        results << background if background && results.none? { |entry| entry[:id] == background[:id] }
        results
      end

      # Blocking poll loop. `once: true` runs a single tick then returns
      # (used by tests). Otherwise sleep `interval` seconds between ticks
      # until TERM/INT or the pidfile no longer names this process.
      public_class_method def self.worker_loop(opts = {}) # rubocop:disable Naming/PredicateMethod
        interval = (opts[:interval] || DEFAULT_INTERVAL).to_i
        interval = DEFAULT_INTERVAL if interval <= 0
        once = opts[:once] ? true : false
        trap_shutdown! unless once

        loop do
          begin
            tick
          rescue StandardError => e
            warn("[PWN::AI::Cron] worker tick failed: #{e.class}: #{e.message}")
          end
          break if once
          break if @worker_stop
          break if File.exist?(pid_file) && read_pid != Process.pid

          slept = 0
          while slept < interval
            break if @worker_stop

            step = [1, interval - slept].min
            sleep(step)
            slept += step
          end
          break if @worker_stop
        end
        true
      end

      # PWN::Setup hook — start (or restart) the background worker after
      # any setup action so YAML-only default jobs actually fire.
      public_class_method def self.ensure_worker(opts = {})
        start_worker(
          interval: opts[:interval] || DEFAULT_INTERVAL,
          restart: opts.fetch(:restart, false),
          foreground: false
        )
      end

      # Supported Method Parameters::
      #   PWN::AI::Cron.install_worker_crontab
      # Append an @reboot line so the worker comes back after a reboot.
      # Idempotent. Does not remove existing per-job crontab lines.
      public_class_method def self.install_worker_crontab(opts = {})
        install_crontab_worker(opts)
      rescue StandardError => e
        warn("[PWN::AI::Cron] install_worker_crontab failed: #{e.class}: #{e.message}")
        nil
      end

      private_class_method def self.parse_time(opts = {})
        value = opts[:value]
        return nil if value.nil? || value.to_s.empty?
        return value if value.is_a?(Time)

        Time.parse(value.to_s)
      rescue StandardError
        nil
      end

      private_class_method def self.relative_seconds(opts = {})
        schedule = opts[:schedule]
        s = schedule.to_s.strip.downcase
        case s
        when /\A(?:every\s+)?(\d+)\s*(s|sec|secs|second|seconds)\z/
          Regexp.last_match(1).to_i
        when /\A(?:every\s+)?(\d+)\s*(m|min|mins|minute|minutes)\z/
          Regexp.last_match(1).to_i * 60
        when /\A(?:every\s+)?(\d+)\s*(h|hr|hrs|hour|hours)\z/
          Regexp.last_match(1).to_i * 3_600
        end
      end

      private_class_method def self.cron_match?(opts = {})
        fields = opts[:fields]
        time = opts[:time]
        min, hour = fields
        cron_field?(expr: min, value: time.min, min: 0, max: 59) &&
          cron_field?(expr: hour, value: time.hour, min: 0, max: 23) &&
          cron_date_match?(fields: fields, time: time)
      end

      private_class_method def self.cron_date_match?(opts = {})
        _min, _hour, mday, mon, wday = opts[:fields]
        time = opts[:time]
        return false unless cron_field?(expr: mon, value: time.month, min: 1, max: 12)

        month_day = cron_field?(expr: mday, value: time.day, min: 1, max: 31)
        week_day = cron_field?(expr: wday, value: time.wday, min: 0, max: 7)
        mday.start_with?('*') || wday.start_with?('*') ? month_day && week_day : month_day || week_day
      end

      # Validate all list members before OR matching can mask an invalid member.
      private_class_method def self.cron_field_valid?(opts = {})
        parts = opts[:expr].to_s.split(',', -1)
        return false if parts.empty?

        parts.all? do |part|
          match = %r{\A(?:(\*)|(\d+)(?:-(\d+))?)(?:/(\d+))?\z}.match(part)
          next false unless match

          wildcard, first, last, step = match.captures
          next false if step && (step.to_i.zero? || (!wildcard && !last))
          next true if wildcard

          first = first.to_i
          last = last ? last.to_i : first
          first.between?(opts[:min], opts[:max]) && last.between?(first, opts[:max])
        end
      end

      private_class_method def self.cron_field?(opts = {})
        expr = opts[:expr]
        value = opts[:value]
        min = opts[:min]
        max = opts[:max]
        expr.to_s.split(',').any? do |part|
          cron_atom?(atom: part, value: value, min: min, max: max) ||
            (min.zero? && max == 7 && value.zero? && cron_atom?(atom: part, value: 7, min: min, max: max))
        end
      end

      private_class_method def self.cron_atom?(opts = {})
        atom = opts[:atom]
        value = opts[:value]
        min = opts[:min]
        max = opts[:max]
        atom = atom.to_s.strip
        return false if atom.empty?
        return (min..max).cover?(value) if atom == '*'

        if atom =~ %r{\A\*/(\d+)\z}
          step = Regexp.last_match(1).to_i
          return false if step <= 0

          return ((value - min) % step).zero?
        end
        if atom =~ %r{\A(\d+)-(\d+)/(\d+)\z}
          a = Regexp.last_match(1).to_i
          b = Regexp.last_match(2).to_i
          step = Regexp.last_match(3).to_i
          return false if step <= 0

          return value.between?(a, b) && ((value - a) % step).zero?
        end
        return value.between?(Regexp.last_match(1).to_i, Regexp.last_match(2).to_i) if atom =~ /\A(\d+)-(\d+)\z/

        n = Integer(atom, 10)
        # cron Sunday is 0 or 7
        return true if n == value
        return true if min.zero? && max == 7 && ((n == 7 && value.zero?) || (n.zero? && value == 7))

        false
      rescue ArgumentError
        false
      end

      private_class_method def self.read_pid
        return nil unless File.exist?(pid_file)

        Integer(File.read(pid_file).to_s.strip)
      rescue ArgumentError, TypeError
        nil
      end

      private_class_method def self.write_pid(opts = {})
        FileUtils.mkdir_p(cron_dir)
        File.write(pid_file, "#{opts[:pid] || Process.pid}\n")
      end

      private_class_method def self.clear_pid(opts = {})
        pid = opts[:pid]
        current = read_pid
        FileUtils.rm_f(pid_file) if pid.nil? || current.nil? || current == pid
      end

      private_class_method def self.process_alive?(opts = {})
        pid = opts[:pid]
        return false if pid.nil? || pid.to_i <= 1

        Process.kill(0, pid.to_i)
        true
      rescue Errno::ESRCH
        false
      rescue Errno::EPERM
        true
      end

      private_class_method def self.trap_shutdown!
        @worker_stop = false
        stopper = ->(_sig) { @worker_stop = true }
        Signal.trap('TERM', &stopper)
        Signal.trap('INT', &stopper)
      rescue ArgumentError
        nil
      end

      private_class_method def self.worker_ruby_cmd
        rvm = '/usr/local/rvm/bin/rvm'
        if File.executable?(rvm)
          "cd /opt/pwn && #{rvm} ruby-#{RUBY_VERSION}@pwn do ruby -I lib"
        else
          "#{RbConfig.ruby} -I #{File.expand_path('../..', __dir__)}"
        end
      end

      private_class_method def self.worker_spawn_snippet(opts = {})
        interval = opts[:interval].to_i
        bits = [
          "require 'pwn'",
          "require 'fileutils'"
        ]
        unless windows?
          bits << 'begin; Process.setsid; rescue StandardError; nil; end'
          bits << "Signal.trap('HUP', 'IGNORE') rescue nil"
        end
        bits += [
          'FileUtils.mkdir_p(PWN::AI::Cron.cron_dir)',
          'File.write(PWN::AI::Cron.pid_file, Process.pid.to_s + "\n")',
          "PWN::AI::Cron.worker_loop(interval: #{interval})"
        ]
        bits.join(';')
      end

      # ------------------------------------------------------------------
      # OS-agnostic native persistence.
      # jobs.yml remains the source of truth (5-field cron + relative
      # "every 30m"). The in-process worker evaluates due? and fires
      # jobs. A native backend only (a) restarts that worker after
      # reboot / login and (b) optionally plants a calendar trigger per
      # 5-field job so the schedule still fires if the worker is down.
      #
      #   linux   -> systemd --user (Restart=always) else crontab @reboot
      #   osx     -> launchd LaunchAgent (RunAtLoad + KeepAlive)
      #   windows -> schtasks ONLOGON
      #   *bsd / cygwin -> crontab @reboot when crontab(1) exists
      #   else    -> in-process worker only (lives with the login)
      # ------------------------------------------------------------------

      SYSTEMD_WORKER_UNIT = 'pwn-cron-worker.service'
      LAUNCHD_WORKER_LABEL = 'com.0dayinc.pwn.cron.worker'
      SCHTASKS_WORKER_NAME = 'PWN\CronWorker'

      public_class_method def self.os_type
        t = begin
          PWN::Runtime::DetectOS.type
        rescue StandardError
          nil
        end
        return t if t

        host = RbConfig::CONFIG['host_os'].to_s.downcase
        return :windows if host.match?(/mswin|mingw|bccwin|wince|emc/)
        return :cygwin if host.include?('cygwin')
        return :osx if host.include?('darwin')
        return :linux if host.include?('linux')
        return :freebsd if host.include?('freebsd')
        return :netbsd if host.include?('netbsd')
        return :openbsd if host.include?('openbsd')

        :unknown
      end

      public_class_method def self.windows?
        os_type == :windows
      end

      public_class_method def self.scheduler_file
        File.join(cron_dir, 'scheduler.yml')
      end

      public_class_method def self.scheduler_config
        path = scheduler_file
        return { enabled: true, backend: nil } unless File.exist?(path)

        raw = YAML.safe_load_file(
          path,
          permitted_classes: [Symbol, Time],
          symbolize_names: true
        ) || {}
        {
          enabled: raw.key?(:enabled) ? raw[:enabled] == true : true,
          backend: raw[:backend]&.to_sym,
          updated_at: raw[:updated_at]
        }
      rescue StandardError
        { enabled: true, backend: nil }
      end

      public_class_method def self.cron_enabled?
        scheduler_config[:enabled] != false
      end

      public_class_method def self.persist_scheduler_config(opts = {})
        cfg = scheduler_config.merge(
          enabled: opts.fetch(:enabled, cron_enabled?),
          backend: (opts[:backend] || scheduler_config[:backend])&.to_sym,
          updated_at: Time.now.utc.iso8601
        )
        FileUtils.mkdir_p(cron_dir)
        File.write(scheduler_file, YAML.dump(cfg))
        cfg
      end

      public_class_method def self.apply_native?(opts = {})
        return opts[:apply] if opts.key?(:apply)
        return false unless ENV['PWN_CRON_DIR'].to_s.empty?

        default = File.join(Dir.home, '.pwn', 'cron')
        File.expand_path(cron_dir.to_s) == File.expand_path(default)
      end

      public_class_method def self.which_bin(opts = {})
        name = opts[:name].to_s
        return '' if name.empty?

        exts = windows? ? %w[.exe .bat .cmd] + [''] : ['']
        ENV.fetch('PATH', '').split(File::PATH_SEPARATOR).each do |dir|
          exts.each do |ext|
            cand = File.join(dir, "#{name}#{ext}")
            return cand if File.file?(cand) && File.executable?(cand)
          end
        end
        ''
      end

      public_class_method def self.crontab_available?
        !which_bin(name: 'crontab').empty?
      end

      public_class_method def self.systemd_user_available?
        return false if which_bin(name: 'systemctl').empty?
        return false unless apply_native?

        system('systemctl', '--user', 'show-environment',
               out: File::NULL, err: File::NULL)
      rescue StandardError
        false
      end

      public_class_method def self.schtasks_available?
        !which_bin(name: 'schtasks').empty?
      end

      # Supported Method Parameters::
      #   PWN::AI::Cron.scheduler_backend(os: optional, backend: optional force)
      public_class_method def self.scheduler_backend(opts = {})
        return opts[:backend].to_sym if opts[:backend]

        unless opts[:os]
          persisted = scheduler_config[:backend]
          return persisted if persisted
        end

        os = (opts[:os] || os_type).to_sym
        case os
        when :windows
          schtasks_available? ? :schtasks : :worker
        when :osx
          :launchd
        when :linux
          if systemd_user_available?
            :systemd_user
          elsif crontab_available?
            :crontab
          else
            :worker
          end
        else
          crontab_available? ? :crontab : :worker
        end
      end

      public_class_method def self.native_unit_dir(opts = {})
        backend = (opts[:backend] || scheduler_backend).to_sym
        sandboxed = !ENV['PWN_CRON_DIR'].to_s.empty? || !apply_native?(opts)
        return File.join(cron_dir, 'native') if sandboxed

        case backend
        when :launchd
          File.join(Dir.home, 'Library', 'LaunchAgents')
        when :systemd_user
          File.join(Dir.home, '.config', 'systemd', 'user')
        else
          File.join(cron_dir, 'native')
        end
      end

      public_class_method def self.ruby_lib_dir
        File.expand_path('../..', __dir__)
      end

      public_class_method def self.ruby_eval_argv(opts = {})
        snippet = opts[:snippet].to_s
        [RbConfig.ruby, '-I', ruby_lib_dir, '-e', snippet]
      end

      public_class_method def self.ruby_eval_shell(opts = {})
        argv = ruby_eval_argv(opts)
        log = opts[:log]
        if windows?
          cmd = argv.map { |a| /[\s"]/.match?(a) ? "\"#{a.gsub('"', '""')}\"" : a }.join(' ')
          log ? "#{cmd} >> #{log} 2>&1" : cmd
        else
          cmd = Shellwords.join(argv)
          log ? "#{cmd} >> #{Shellwords.escape(log.to_s)} 2>&1" : cmd
        end
      end

      # Convert a 5-field cron expression into a portable calendar hash.
      # Returns nil for relative schedules or expressions we cannot map.
      public_class_method def self.cron_to_calendar(opts = {})
        schedule = opts[:schedule].to_s.strip
        return nil if relative_seconds(schedule: schedule)

        fields = schedule.split
        return nil unless fields.length == 5

        min, hour, mday, mon, wday = fields
        return nil unless min.match?(/\A\d+\z/) && hour.match?(/\A\d+\z/)
        return nil unless mon == '*'

        minute = min.to_i
        hr = hour.to_i
        return nil unless minute.between?(0, 59) && hr.between?(0, 23)

        if mday == '*' && wday == '*'
          { kind: :daily, minute: minute, hour: hr }
        elsif mday == '*' && wday.match?(/\A[0-7]\z/)
          wd = wday.to_i
          wd = 0 if wd == 7
          { kind: :weekly, minute: minute, hour: hr, wday: wd }
        elsif wday == '*' && mday.match?(/\A\d+\z/)
          { kind: :monthly, minute: minute, hour: hr, mday: mday.to_i }
        end
      end

      public_class_method def self.systemd_on_calendar(opts = {})
        cal = opts[:calendar] || cron_to_calendar(schedule: opts[:schedule])
        return nil unless cal

        hhmmss = format('%<h>02d:%<m>02d:00', h: cal[:hour], m: cal[:minute])
        case cal[:kind]
        when :daily then "*-*-* #{hhmmss}"
        when :weekly
          dow = %w[Sun Mon Tue Wed Thu Fri Sat][cal[:wday]]
          "#{dow} *-*-* #{hhmmss}"
        when :monthly then "*-*-#{format('%<d>02d', d: cal[:mday])} #{hhmmss}"
        end
      end

      public_class_method def self.launchd_calendar_interval(opts = {})
        cal = opts[:calendar] || cron_to_calendar(schedule: opts[:schedule])
        return nil unless cal

        ints = { 'Hour' => cal[:hour], 'Minute' => cal[:minute] }
        ints['Weekday'] = cal[:wday] if cal[:kind] == :weekly
        ints['Day'] = cal[:mday] if cal[:kind] == :monthly
        ints
      end

      public_class_method def self.schtasks_spec(opts = {})
        cal = opts[:calendar] || cron_to_calendar(schedule: opts[:schedule])
        return nil unless cal

        st = format('%<h>02d:%<m>02d', h: cal[:hour], m: cal[:minute])
        case cal[:kind]
        when :daily then { sc: 'DAILY', st: st }
        when :weekly
          days = %w[SUN MON TUE WED THU FRI SAT]
          { sc: 'WEEKLY', st: st, d: days[cal[:wday]] }
        when :monthly then { sc: 'MONTHLY', st: st, d: cal[:mday].to_s }
        end
      end
      # Supported Method Parameters::
      #   PWN::AI::Cron.install_scheduler(
      #     enabled: true,
      #     backend: optional force,
      #     apply:   optional (default true unless PWN_CRON_DIR is set),
      #     sync_jobs: true
      #   )
      public_class_method def self.install_scheduler(opts = {})
        enabled = opts.fetch(:enabled, true)
        return uninstall_scheduler(opts) unless enabled

        backend = scheduler_backend(opts)
        apply = apply_native?(opts)
        %i[systemd_user launchd schtasks crontab].each do |other|
          next if other == backend

          uninstall_scheduler(backend: other, apply: apply, persist: false, stop: false)
        end

        persist_scheduler_config(enabled: true, backend: backend)
        result = case backend
                 when :systemd_user then install_systemd_user_worker(apply: apply)
                 when :launchd then install_launchd_worker(apply: apply)
                 when :schtasks then install_schtasks_worker(apply: apply)
                 when :crontab then install_crontab_worker(apply: apply)
                 else
                   { backend: :worker, persisted: false, note: 'in-process worker only' }
                 end

        jobs_sync = if opts.fetch(:sync_jobs, true)
                      sync_native_jobs(backend: backend, apply: apply)
                    else
                      []
                    end
        { ok: true, backend: backend, apply: apply, worker: result, jobs: jobs_sync }
      rescue StandardError => e
        warn("[PWN::AI::Cron] install_scheduler failed: #{e.class}: #{e.message}")
        { ok: false, error: "#{e.class}: #{e.message}" }
      end

      public_class_method def self.uninstall_scheduler(opts = {})
        backend = (opts[:backend] || scheduler_config[:backend] || scheduler_backend).to_sym
        apply = apply_native?(opts)
        persist_scheduler_config(enabled: false, backend: backend) unless opts[:persist] == false
        stop_worker if opts.fetch(:stop, true)

        removed = case backend
                  when :systemd_user then uninstall_systemd_user(apply: apply)
                  when :launchd then uninstall_launchd(apply: apply)
                  when :schtasks then uninstall_schtasks(apply: apply)
                  when :crontab then uninstall_crontab(apply: apply)
                  else
                    []
                  end
        { ok: true, backend: backend, apply: apply, removed: removed }
      rescue StandardError => e
        warn("[PWN::AI::Cron] uninstall_scheduler failed: #{e.class}: #{e.message}")
        { ok: false, error: "#{e.class}: #{e.message}" }
      end

      public_class_method def self.sync_scheduler(opts = {})
        return uninstall_scheduler(opts) unless opts.fetch(:enabled, cron_enabled?)

        install_scheduler(opts.merge(sync_jobs: true))
      end

      public_class_method def self.scheduler_status(opts = {})
        backend = scheduler_backend(opts)
        {
          os: os_type,
          backend: backend,
          enabled: cron_enabled?,
          apply: apply_native?(opts),
          config: scheduler_config,
          worker: worker_status,
          unit_dir: native_unit_dir(backend: backend, apply: apply_native?(opts))
        }
      end

      public_class_method def self.install_native_job(opts = {})
        job = opts[:job]
        return { skipped: true, reason: :housekeeping_internal_only } if housekeeping_job?(job: job)
        return nil unless job.is_a?(Hash) && job[:id]

        backend = (opts[:backend] || scheduler_backend).to_sym
        apply = apply_native?(opts)
        case backend
        when :crontab then install_crontab_job(job: job, apply: apply)
        when :systemd_user then install_systemd_user_job(job: job, apply: apply)
        when :launchd then install_launchd_job(job: job, apply: apply)
        when :schtasks then install_schtasks_job(job: job, apply: apply)
        else
          { backend: backend, skipped: true, reason: :worker_only }
        end
      end

      public_class_method def self.remove_native_job(opts = {})
        job = opts[:job] || { id: opts[:id], name: opts[:name] }
        return { skipped: true, reason: :housekeeping_internal_only } if housekeeping_job?(job: job)

        backend = (opts[:backend] || scheduler_backend).to_sym
        apply = apply_native?(opts)
        case backend
        when :crontab then uninstall_crontab_job(job: job, apply: apply)
        when :systemd_user then uninstall_systemd_user_job(job: job, apply: apply)
        when :launchd then uninstall_launchd_job(job: job, apply: apply)
        when :schtasks then uninstall_schtasks_job(job: job, apply: apply)
        else
          { backend: backend, skipped: true }
        end
      end

      public_class_method def self.sync_native_jobs(opts = {})
        backend = (opts[:backend] || scheduler_backend).to_sym
        apply = apply_native?(opts)
        load_jobs.map do |_id, job|
          next unless job.is_a?(Hash)

          if job[:enabled]
            install_native_job(job: job, backend: backend, apply: apply)
          else
            remove_native_job(job: job, backend: backend, apply: apply)
          end
        end.compact
      end
      # ---- crontab -------------------------------------------------------

      public_class_method def self.install_crontab_worker(opts = {})
        apply = apply_native?(opts)
        marker = 'PWN::AI::Cron.ensure_worker'
        line = "@reboot #{ruby_eval_shell(snippet: 'ENV["PWN_CRON_NATIVE"] = "1"; require "pwn"; PWN::AI::Cron.ensure_worker(restart: false)', log: worker_log)}"
        preview = "# pwn-cron worker\n#{line}\n"
        write_native_preview(name: 'worker.crontab', body: preview)
        return { backend: :crontab, apply: false, line: line } unless apply && crontab_available?

        existing = crontab_read
        return { backend: :crontab, already: true, line: line } if existing.include?(marker)

        crontab_write(body: "#{existing.rstrip}\n#{preview}")
        { backend: :crontab, apply: true, line: line }
      end

      public_class_method def self.install_crontab_job(opts = {})
        job = opts[:job]
        return { skipped: true, reason: :housekeeping_internal_only } if housekeeping_job?(job: job)

        apply = apply_native?(opts)
        snippet = "require \"pwn\"; PWN::AI::Cron.run(id: #{job[:id].to_s.inspect})"
        line = "#{job[:schedule]} #{ruby_eval_shell(snippet: snippet, log: File.join(cron_dir, 'cron.log'))}"
        block = "# pwn-cron #{job[:name]} (#{job[:id]})\n#{line}\n"
        write_native_preview(name: "job-#{job[:id]}.crontab", body: block)
        return { backend: :crontab, apply: false, line: line, id: job[:id] } unless apply && crontab_available?

        existing = crontab_read
        return { backend: :crontab, already: true, id: job[:id], line: line } if existing.include?(job[:id].to_s)

        crontab_write(body: "#{existing.rstrip}\n#{block}")
        { backend: :crontab, apply: true, id: job[:id], line: line }
      end

      public_class_method def self.uninstall_crontab(opts = {})
        apply = apply_native?(opts)
        return [:preview] unless apply && crontab_available?

        existing = crontab_read
        cleaned = strip_pwn_crontab(existing: existing)
        crontab_write(body: cleaned) if cleaned != existing
        [:crontab]
      end

      public_class_method def self.uninstall_crontab_job(opts = {})
        job = opts[:job]
        apply = apply_native?(opts)
        FileUtils.rm_f(File.join(cron_dir, 'native', "job-#{job[:id]}.crontab"))
        return { backend: :crontab, apply: false, id: job[:id] } unless apply && crontab_available?

        existing = crontab_read
        cleaned = strip_pwn_crontab(existing: existing, id: job[:id].to_s)
        crontab_write(body: cleaned) if cleaned != existing
        { backend: :crontab, apply: true, id: job[:id], removed: true }
      end

      # ---- systemd --user ------------------------------------------------

      public_class_method def self.install_systemd_user_worker(opts = {})
        apply = apply_native?(opts)
        exec_start = ruby_eval_shell(
          snippet: 'ENV["PWN_CRON_NATIVE"] = "1"; require "pwn"; PWN::AI::Cron.start_worker(restart: false, foreground: true)'
        )
        body = <<~UNIT
          [Unit]
          Description=PWN cron worker (evaluates ~/.pwn/cron/jobs.yml schedules)
          After=default.target

          [Service]
          Type=simple
          ExecStart=#{exec_start}
          Restart=always
          RestartSec=5
          Environment=PWN_CRON_DIR=#{cron_dir}
          WorkingDirectory=#{ruby_lib_dir}

          [Install]
          WantedBy=default.target
        UNIT
        path = write_unit_file(backend: :systemd_user, name: SYSTEMD_WORKER_UNIT, body: body, apply: apply)
        if apply
          systemd_user(args: ['daemon-reload'])
          systemd_user(args: ['enable', '--now', SYSTEMD_WORKER_UNIT])
          enable_linger
        end
        { backend: :systemd_user, unit: SYSTEMD_WORKER_UNIT, path: path, apply: apply }
      end

      public_class_method def self.install_systemd_user_job(opts = {})
        job = opts[:job]
        return { skipped: true, reason: :housekeeping_internal_only } if housekeeping_job?(job: job)

        apply = apply_native?(opts)
        cal = cron_to_calendar(schedule: job[:schedule])
        oncal = systemd_on_calendar(calendar: cal)
        return { backend: :systemd_user, id: job[:id], skipped: true, reason: :no_calendar } unless oncal

        svc = systemd_job_service(job: job)
        tmr = systemd_job_timer(job: job)
        snippet = "require \"pwn\"; PWN::AI::Cron.run(id: #{job[:id].to_s.inspect})"
        exec_start = ruby_eval_shell(snippet: snippet)
        svc_body = <<~UNIT
          [Unit]
          Description=PWN cron job #{job[:name]} (#{job[:id]})

          [Service]
          Type=oneshot
          ExecStart=#{exec_start}
          Environment=PWN_CRON_DIR=#{cron_dir}
        UNIT
        tmr_body = <<~UNIT
          [Unit]
          Description=PWN cron timer #{job[:name]} (#{job[:schedule]})

          [Timer]
          OnCalendar=#{oncal}
          Persistent=true
          Unit=#{svc}

          [Install]
          WantedBy=timers.target
        UNIT
        svc_path = write_unit_file(backend: :systemd_user, name: svc, body: svc_body, apply: apply)
        tmr_path = write_unit_file(backend: :systemd_user, name: tmr, body: tmr_body, apply: apply)
        if apply
          systemd_user(args: ['daemon-reload'])
          systemd_user(args: ['enable', '--now', tmr])
        end
        { backend: :systemd_user, id: job[:id], service: svc, timer: tmr, on_calendar: oncal,
          paths: [svc_path, tmr_path], apply: apply }
      end

      public_class_method def self.uninstall_systemd_user(opts = {})
        apply = apply_native?(opts)
        names = [SYSTEMD_WORKER_UNIT]
        load_jobs.each_value do |job|
          next unless job.is_a?(Hash)

          names << systemd_job_timer(job: job)
          names << systemd_job_service(job: job)
        end
        if apply
          names.each { |u| systemd_user(args: ['disable', '--now', u]) }
          systemd_user(args: ['daemon-reload'])
        end
        names.each { |n| rm_unit_file(backend: :systemd_user, name: n, apply: apply) }
        names
      end

      public_class_method def self.uninstall_systemd_user_job(opts = {})
        job = opts[:job]
        apply = apply_native?(opts)
        svc = systemd_job_service(job: job)
        tmr = systemd_job_timer(job: job)
        if apply
          systemd_user(args: ['disable', '--now', tmr])
          systemd_user(args: ['disable', '--now', svc])
          systemd_user(args: ['daemon-reload'])
        end
        rm_unit_file(backend: :systemd_user, name: svc, apply: apply)
        rm_unit_file(backend: :systemd_user, name: tmr, apply: apply)
        { backend: :systemd_user, id: job[:id], removed: [svc, tmr] }
      end
      # ---- launchd -------------------------------------------------------

      public_class_method def self.install_launchd_worker(opts = {})
        apply = apply_native?(opts)
        label = LAUNCHD_WORKER_LABEL
        plist = launchd_plist(
          label: label,
          argv: ruby_eval_argv(snippet: 'ENV["PWN_CRON_NATIVE"] = "1"; require "pwn"; PWN::AI::Cron.start_worker(restart: false, foreground: true)'),
          keepalive: true,
          run_at_load: true
        )
        path = write_unit_file(backend: :launchd, name: "#{label}.plist", body: plist, apply: apply)
        launchctl_load(path: path, label: label) if apply
        { backend: :launchd, label: label, path: path, apply: apply }
      end

      public_class_method def self.install_launchd_job(opts = {})
        job = opts[:job]
        return { skipped: true, reason: :housekeeping_internal_only } if housekeeping_job?(job: job)

        apply = apply_native?(opts)
        ints = launchd_calendar_interval(schedule: job[:schedule])
        return { backend: :launchd, id: job[:id], skipped: true, reason: :no_calendar } unless ints

        label = launchd_job_label(job: job)
        argv = ruby_eval_argv(snippet: "require \"pwn\"; PWN::AI::Cron.run(id: #{job[:id].to_s.inspect})")
        plist = launchd_plist(label: label, argv: argv, keepalive: false, run_at_load: false, calendar: ints)
        path = write_unit_file(backend: :launchd, name: "#{label}.plist", body: plist, apply: apply)
        launchctl_load(path: path, label: label) if apply
        { backend: :launchd, id: job[:id], label: label, path: path, calendar: ints, apply: apply }
      end

      public_class_method def self.uninstall_launchd(opts = {})
        apply = apply_native?(opts)
        labels = [LAUNCHD_WORKER_LABEL]
        load_jobs.each_value do |job|
          next unless job.is_a?(Hash)

          labels << launchd_job_label(job: job)
        end
        labels.each do |label|
          path = unit_file_path(backend: :launchd, name: "#{label}.plist", apply: apply)
          launchctl_unload(path: path, label: label) if apply
          rm_unit_file(backend: :launchd, name: "#{label}.plist", apply: apply)
        end
        labels
      end

      public_class_method def self.uninstall_launchd_job(opts = {})
        job = opts[:job]
        apply = apply_native?(opts)
        label = launchd_job_label(job: job)
        path = unit_file_path(backend: :launchd, name: "#{label}.plist", apply: apply)
        launchctl_unload(path: path, label: label) if apply
        rm_unit_file(backend: :launchd, name: "#{label}.plist", apply: apply)
        { backend: :launchd, id: job[:id], removed: label }
      end

      # ---- schtasks (Windows) -------------------------------------------

      public_class_method def self.install_schtasks_worker(opts = {})
        apply = apply_native?(opts)
        tr = ruby_eval_shell(snippet: 'ENV["PWN_CRON_NATIVE"] = "1"; require "pwn"; PWN::AI::Cron.ensure_worker(restart: false)')
        argv = ['schtasks', '/Create', '/F', '/TN', SCHTASKS_WORKER_NAME, '/SC', 'ONLOGON', '/RL', 'LIMITED', '/TR', tr]
        write_native_preview(name: 'worker.schtasks.txt', body: argv.inspect)
        run_argv(argv: argv) if apply && schtasks_available?
        { backend: :schtasks, name: SCHTASKS_WORKER_NAME, tr: tr, apply: apply }
      end

      public_class_method def self.install_schtasks_job(opts = {})
        job = opts[:job]
        return { skipped: true, reason: :housekeeping_internal_only } if housekeeping_job?(job: job)

        apply = apply_native?(opts)
        spec = schtasks_spec(schedule: job[:schedule])
        return { backend: :schtasks, id: job[:id], skipped: true, reason: :no_calendar } unless spec

        name = schtasks_job_name(job: job)
        tr = ruby_eval_shell(snippet: "require \"pwn\"; PWN::AI::Cron.run(id: #{job[:id].to_s.inspect})")
        argv = ['schtasks', '/Create', '/F', '/TN', name, '/SC', spec[:sc], '/ST', spec[:st], '/RL', 'LIMITED', '/TR', tr]
        argv += ['/D', spec[:d]] if spec[:d]
        write_native_preview(name: "job-#{job[:id]}.schtasks.txt", body: argv.inspect)
        run_argv(argv: argv) if apply && schtasks_available?
        { backend: :schtasks, id: job[:id], name: name, spec: spec, apply: apply }
      end

      public_class_method def self.uninstall_schtasks(opts = {})
        apply = apply_native?(opts)
        names = [SCHTASKS_WORKER_NAME]
        load_jobs.each_value do |job|
          next unless job.is_a?(Hash)

          names << schtasks_job_name(job: job)
        end
        names.each { |n| run_argv(argv: ['schtasks', '/Delete', '/F', '/TN', n]) if apply && schtasks_available? }
        names
      end

      public_class_method def self.uninstall_schtasks_job(opts = {})
        job = opts[:job]
        apply = apply_native?(opts)
        name = schtasks_job_name(job: job)
        run_argv(argv: ['schtasks', '/Delete', '/F', '/TN', name]) if apply && schtasks_available?
        FileUtils.rm_f(File.join(cron_dir, 'native', "job-#{job[:id]}.schtasks.txt"))
        { backend: :schtasks, id: job[:id], removed: name }
      end
      # ---- helpers -------------------------------------------------------

      private_class_method def self.windows_taskkill(opts = {})
        pid = opts[:pid]
        return unless pid

        system('taskkill', '/PID', pid.to_s, '/F', '/T', out: File::NULL, err: File::NULL)
      rescue StandardError
        nil
      end

      private_class_method def self.write_native_preview(opts = {})
        dir = File.join(cron_dir, 'native')
        FileUtils.mkdir_p(dir)
        File.write(File.join(dir, opts[:name].to_s), opts[:body].to_s)
      end

      private_class_method def self.unit_file_path(opts = {})
        File.join(native_unit_dir(backend: opts[:backend], apply: opts[:apply]), opts[:name].to_s)
      end

      private_class_method def self.write_unit_file(opts = {})
        dir = native_unit_dir(backend: opts[:backend], apply: opts[:apply])
        FileUtils.mkdir_p(dir)
        path = File.join(dir, opts[:name].to_s)
        File.write(path, opts[:body].to_s)
        write_native_preview(name: opts[:name], body: opts[:body]) unless dir == File.join(cron_dir, 'native')
        path
      end

      private_class_method def self.rm_unit_file(opts = {})
        FileUtils.rm_f(unit_file_path(opts))
        FileUtils.rm_f(File.join(cron_dir, 'native', opts[:name].to_s))
      end

      private_class_method def self.crontab_read
        `crontab -l 2>/dev/null`.to_s
      rescue StandardError
        ''
      end

      private_class_method def self.crontab_write(opts = {})
        body = opts[:body]
        IO.popen('crontab -', 'w') { |io| io.write(body.to_s.end_with?("\n") ? body : "#{body}\n") }
      end

      private_class_method def self.strip_pwn_crontab(opts = {})
        existing = opts[:existing]
        id = opts[:id]
        lines = existing.to_s.split("\n")
        out = []
        skip = false
        lines.each do |line|
          if id
            if line.include?("(#{id})") || line.include?(id)
              skip = line.start_with?('#')
              next
            end
            if skip
              skip = false
              next unless line.start_with?('#')
            end
          elsif line.match?(/# pwn-cron\b/) || line.include?('PWN::AI::Cron.ensure_worker') || line.include?('PWN::AI::Cron.run(id:')
            skip = line.start_with?('#')
            next
          elsif skip
            skip = false
            next
          end
          out << line
        end
        "#{out.join("\n").rstrip}\n"
      end

      private_class_method def self.systemd_user(opts = {})
        system('systemctl', '--user', *Array(opts[:args]), out: File::NULL, err: File::NULL)
      rescue StandardError
        nil
      end

      private_class_method def self.enable_linger
        user = begin
          Etc.getlogin || Etc.getpwuid(Process.uid).name
        rescue StandardError
          nil
        end
        return unless user && !which_bin(name: 'loginctl').empty?

        system('loginctl', 'enable-linger', user, out: File::NULL, err: File::NULL)
      rescue StandardError
        nil
      end

      private_class_method def self.systemd_job_service(opts = {})
        job = opts[:job]
        "pwn-cron-j#{job[:id]}.service"
      end

      private_class_method def self.systemd_job_timer(opts = {})
        job = opts[:job]
        "pwn-cron-j#{job[:id]}.timer"
      end

      private_class_method def self.launchd_job_label(opts = {})
        job = opts[:job]
        "com.0dayinc.pwn.cron.job.#{job[:id]}"
      end

      private_class_method def self.schtasks_job_name(opts = {})
        job = opts[:job]
        "PWN\\job-#{job[:id]}"
      end

      private_class_method def self.xml_escape(opts = {})
        opts[:str].to_s.gsub('&', '&amp;').gsub('<', '&lt;').gsub('>', '&gt;').gsub('"', '&quot;')
      end

      private_class_method def self.launchd_plist(opts = {})
        argv_xml = Array(opts[:argv]).map { |a| "    <string>#{xml_escape(str: a)}</string>" }.join("\n")
        cal = opts[:calendar]
        cal_xml = if cal
                    keys = cal.map { |k, v| "    <key>#{k}</key>\n    <integer>#{v}</integer>" }.join("\n")
                    "  <key>StartCalendarInterval</key>\n  <dict>\n#{keys}\n  </dict>\n"
                  else
                    ''
                  end
        env = "  <key>EnvironmentVariables</key>\n  <dict>\n    <key>PWN_CRON_DIR</key>\n    <string>#{xml_escape(str: cron_dir)}</string>\n  </dict>\n"
        <<~PLIST
          <?xml version="1.0" encoding="UTF-8"?>
          <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
          <plist version="1.0">
          <dict>
            <key>Label</key>
            <string>#{xml_escape(str: opts[:label])}</string>
            <key>ProgramArguments</key>
            <array>
          #{argv_xml}
            </array>
          #{env}  <key>RunAtLoad</key>
            <#{opts[:run_at_load] ? 'true' : 'false'}/>
            <key>KeepAlive</key>
            <#{opts[:keepalive] ? 'true' : 'false'}/>
            <key>StandardOutPath</key>
            <string>#{xml_escape(str: worker_log)}</string>
            <key>StandardErrorPath</key>
            <string>#{xml_escape(str: worker_log)}</string>
          #{cal_xml}</dict>
          </plist>
        PLIST
      end

      private_class_method def self.launchctl_load(opts = {})
        uid = Process.uid
        domain = "gui/#{uid}/#{opts[:label]}"
        system('launchctl', 'bootout', domain, out: File::NULL, err: File::NULL)
        unless system('launchctl', 'bootstrap', "gui/#{uid}", opts[:path].to_s, out: File::NULL, err: File::NULL)
          system('launchctl', 'unload', opts[:path].to_s, out: File::NULL, err: File::NULL)
          system('launchctl', 'load', '-w', opts[:path].to_s, out: File::NULL, err: File::NULL)
        end
      rescue StandardError
        nil
      end

      private_class_method def self.launchctl_unload(opts = {})
        uid = Process.uid
        system('launchctl', 'bootout', "gui/#{uid}/#{opts[:label]}", out: File::NULL, err: File::NULL)
        system('launchctl', 'unload', opts[:path].to_s, out: File::NULL, err: File::NULL)
      rescue StandardError
        nil
      end

      private_class_method def self.run_argv(opts = {})
        system(*Array(opts[:argv]), out: File::NULL, err: File::NULL)
      rescue StandardError
        nil
      end

      # Author(s):: 0day Inc. <support@0dayinc.com>

      public_class_method def self.authors
        "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
      end

      # Display Usage for this Module
      public_class_method def self.help
        puts "USAGE:
          # Run cron dir and return its result
          #{self}.cron_dir

          # Run list and return its result
          #{self}.list

          # Run create and return its result
          #{self}.create(
            name: 'optional - binary or identifier name (defaults to job-)',
            schedule: 'required - required e.g. 0 * * * * or 30m or every 2h',
            prompt: 'optional - pwn-ai prompt to run',
            ruby: 'optional - ruby snippet to eval',
            script: 'optional - path to external script',
            delivery: 'optional - log|stdout (default log)',
            enabled: 'optional - enabled value consumed by #create',
            sync_native: 'optional - synchronize generic native jobs (default true); defaults are internal only',
            install_crontab: 'optional - install crontab value consumed by #create'
          )

          # Executes the job (for pwn-ai prompt it will use current active AI engine
          #{self}.run(
            id: 'required - id value consumed by #run'
          )

          # Run remove and return its result
          #{self}.remove(
            id: 'optional - id value consumed by #remove',
            sync_native: 'optional - false deletes only the schedule, preserving native schedulers and evidence'
          )

          # Run enable and return its result
          #{self}.enable(
            id: 'optional - id value consumed by #enable'
          )

          # Run disable and return its result
          #{self}.disable(
            id: 'optional - id value consumed by #disable'
          )

          # Install a crontab line that invokes this job via pwn
          #{self}.install_crontab_entry

          # Run install defaults and return its result
          #{self}.install_defaults

          # Runtime paths follow cron_dir (and therefore a stubbed CRON_DIR)
          #{self}.jobs_file

          # Run pid file and return its result
          #{self}.pid_file

          # Run worker log and return its result
          #{self}.worker_log

          # Run due and return its result
          #{self}.due?(
            schedule: 'required - 5-field cron or relative (30m, every 2h)',
            last_run: 'optional - Time / iso8601 / nil',
            now: 'optional - Time (default Time.now)'
          )

          # Run due jobs and return its result
          #{self}.due_jobs(
            now: 'optional - now value consumed by #due_jobs (defaults to Time.now)'
          )

          # Fires every currently-due enabled job via run(). Returns the list
          #{self}.run_due(
            now: 'optional - now value consumed by #run_due (defaults to Time.now)',
            jobs: 'optional - jobs value consumed by #run_due'
          )

          # Run worker status and return its result
          #{self}.worker_status

          # Idempotent. With restart:true (default) a live worker is replaced
          #{self}.start_worker(
            interval: 'optional - interval value consumed by #start_worker',
            foreground: 'optional - foreground value consumed by #start_worker',
            restart: 'optional - restart value consumed by #start_worker (defaults to foreground)'
          )

          # Run stop worker and return its result
          #{self}.stop_worker

          # Single tick used by the loop AND by tests (no sleep)
          #{self}.tick(
            now: 'optional - now value consumed by #tick'
          )

          # Blocking poll loop. `once: true` runs a single tick then returns
          #{self}.worker_loop(
            interval: 'optional - interval value consumed by #worker_loop',
            once: 'optional - once value consumed by #worker_loop'
          )

          # any setup action so YAML-only default jobs actually fire
          #{self}.ensure_worker(
            interval: 'optional - interval value consumed by #ensure_worker (defaults to DEFAULT_INTERVAL)'
          )

          # Append an @reboot line so the worker comes back after a reboot
          #{self}.install_worker_crontab

          # Run os type and return its result
          #{self}.os_type

          # Run windows and return its result
          #{self}.windows?

          # Run scheduler file and return its result
          #{self}.scheduler_file

          # Run scheduler config and return its result
          #{self}.scheduler_config

          # Run cron enabled and return its result
          #{self}.cron_enabled?

          # Run persist scheduler config and return its result
          #{self}.persist_scheduler_config(
            backend: 'optional - backend value consumed by #persist_scheduler_config'
          )

          # Run apply native and return its result
          #{self}.apply_native?(
            apply: 'optional - apply value consumed by #apply_native?'
          )

          # Run which bin and return its result
          #{self}.which_bin(
            name: 'required - binary or identifier name'
          )

          # Run crontab available and return its result
          #{self}.crontab_available?

          # Run systemd user available and return its result
          #{self}.systemd_user_available?

          # Run schtasks available and return its result
          #{self}.schtasks_available?

          # Run scheduler backend and return its result
          #{self}.scheduler_backend(
            backend: 'optional - backend value consumed by #scheduler_backend',
            os: 'optional - os value consumed by #scheduler_backend'
          )

          # Run native unit dir and return its result
          #{self}.native_unit_dir(
            backend: 'optional - backend value consumed by #native_unit_dir'
          )

          # Run ruby lib dir and return its result
          #{self}.ruby_lib_dir

          # Run ruby eval argv and return its result
          #{self}.ruby_eval_argv(
            snippet: 'optional - snippet value consumed by #ruby_eval_argv'
          )

          # Run ruby eval shell and return its result
          #{self}.ruby_eval_shell(
            log: 'optional - log value consumed by #ruby_eval_shell'
          )

          # Convert a 5-field cron expression into a portable calendar hash
          #{self}.cron_to_calendar(
            schedule: 'optional - schedule value consumed by #cron_to_calendar'
          )

          # Run systemd on calendar and return its result
          #{self}.systemd_on_calendar(
            calendar: 'optional - calendar value consumed by #systemd_on_calendar',
            schedule: 'optional - schedule value consumed by #systemd_on_calendar'
          )

          # Run launchd calendar interval and return its result
          #{self}.launchd_calendar_interval(
            calendar: 'optional - calendar value consumed by #launchd_calendar_interval',
            schedule: 'optional - schedule value consumed by #launchd_calendar_interval'
          )

          # Run schtasks spec and return its result
          #{self}.schtasks_spec(
            calendar: 'optional - calendar value consumed by #schtasks_spec',
            schedule: 'optional - schedule value consumed by #schtasks_spec'
          )

          # Run install scheduler and return its result
          #{self}.install_scheduler(
            enabled: 'optional - enabled value consumed by #install_scheduler',
            backend: 'optional - optional force',
            apply: 'optional - optional (default true unless PWN_CRON_DIR is set',
            sync_jobs: 'optional - sync jobs value consumed by #install_scheduler'
          )

          # Run uninstall scheduler and return its result
          #{self}.uninstall_scheduler(
            backend: 'optional - backend value consumed by #uninstall_scheduler',
            persist: 'optional - persist value consumed by #uninstall_scheduler'
          )

          # Run sync scheduler and return its result
          #{self}.sync_scheduler

          # Run scheduler status and return its result
          #{self}.scheduler_status

          # Run install native job and return its result
          #{self}.install_native_job(
            job: 'optional - job value consumed by #install_native_job',
            backend: 'optional - backend value consumed by #install_native_job'
          )

          # Run remove native job and return its result
          #{self}.remove_native_job(
            job: 'optional - job value consumed by #remove_native_job',
            id: 'optional - id value consumed by #remove_native_job',
            name: 'optional - binary or identifier name',
            backend: 'optional - backend value consumed by #remove_native_job'
          )

          # Run sync native jobs and return its result
          #{self}.sync_native_jobs(
            backend: 'optional - backend value consumed by #sync_native_jobs'
          )

          # ---- crontab -------------------------------------------------------
          #{self}.install_crontab_worker

          # Run install crontab job and return its result
          #{self}.install_crontab_job(
            job: 'optional - job value consumed by #install_crontab_job'
          )

          # Run uninstall crontab and return its result
          #{self}.uninstall_crontab

          # Run uninstall crontab job and return its result
          #{self}.uninstall_crontab_job(
            job: 'optional - job value consumed by #uninstall_crontab_job'
          )

          # ---- systemd --user ------------------------------------------------
          #{self}.install_systemd_user_worker

          # Run install systemd user job and return its result
          #{self}.install_systemd_user_job(
            job: 'optional - job value consumed by #install_systemd_user_job'
          )

          # Run uninstall systemd user and return its result
          #{self}.uninstall_systemd_user

          # Run uninstall systemd user job and return its result
          #{self}.uninstall_systemd_user_job(
            job: 'optional - job value consumed by #uninstall_systemd_user_job'
          )

          # ---- launchd -------------------------------------------------------
          #{self}.install_launchd_worker

          # Run install launchd job and return its result
          #{self}.install_launchd_job(
            job: 'optional - job value consumed by #install_launchd_job'
          )

          # Run uninstall launchd and return its result
          #{self}.uninstall_launchd

          # Run uninstall launchd job and return its result
          #{self}.uninstall_launchd_job(
            job: 'optional - job value consumed by #uninstall_launchd_job'
          )

          # ---- schtasks (Windows) -------------------------------------------
          #{self}.install_schtasks_worker

          # Run install schtasks job and return its result
          #{self}.install_schtasks_job(
            job: 'optional - job value consumed by #install_schtasks_job'
          )

          # Run uninstall schtasks and return its result
          #{self}.uninstall_schtasks

          # Run uninstall schtasks job and return its result
          #{self}.uninstall_schtasks_job(
            job: 'optional - job value consumed by #uninstall_schtasks_job'
          )

          # Print the AUTHOR(S) string for this module.
          #{self}.authors
        "
        constants.sort
      end
    end
  end
end
