# frozen_string_literal: true

require 'fileutils'
require 'json'
require 'logger'
require 'securerandom'
require_relative '../redaction'

module PWN
  module Log
    # This plugin is used to instantiate a PWN logger with a custom message format
    module Log
      TRACE_SKIP_METHODS = %i[
        authors help to_s inspect class object_id hash eql? == equal? !
        method public_send send __send__ instance_eval class_eval
        public_class_method private_class_method
        debug_on? debug_progress start_debug_session quiet_debug_tui!
        loud_debug_tui! budget_scar? effective_count safe_check
        rank_for_request usable_preference? cause_crumb
      ].freeze
      TRACE_SKIP_PREFIXES = %w[
        PWN::Log::Log
        PWN::Runtime::REPL
        PWN::Banner
      ].freeze
      DEFAULT_TRACE_PREFIXES = %w[
        PWN::AI::Agent::Loop
        PWN::AI::Agent::Dispatch
      ].freeze
      SECRET_KEY_RX = Regexp.union(PWN::Redaction::MASKED_FIELD, /password|passwd|secret|token|api[_-]?key|authorization|bearer|cookie|session[_-]?id|private[_-]?key|decryptor|credential|ssh[_-]?key|client[_-]?secret|refresh[_-]?token|access[_-]?token|id[_-]?token|vault|csrf/i)
      SECRET_VALUE_RX = %r{
        -----BEGIN\ [A-Z ]*PRIVATE\ KEY----- |
        Bearer\s+[A-Za-z0-9\-._~+/]+=* |
        \beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+ |
        \b(?:sk|rk|pk|xai|xox[baprs]|ghp|gho|ghu|ghs|ghr|glpat|AKIA|ASIA|ya29)[-_][A-Za-z0-9\-_]{16,} |
        \b(?:api[_-]?key|token|secret|password|passwd)\s*[:=]\s*\S+
      }ix

      # Supported Method Parameters::
      # PWN::Log.create(
      # )
      public_class_method def self.append(opts = {})
        level = opts[:level].to_s.downcase.to_sym
        msg = opts[:msg]
        which_self = opts[:which_self].to_s

        driver_name = File.basename($PROGRAM_NAME)

        # Only attempt to exit gracefully if level == :error
        exit_gracefully = false

        # Define Date / Time Format
        datetime_str = '%Y-%m-%d %H:%M:%S.%N%z'

        # Always append to log file
        if level == :learning
          session = SecureRandom.hex
          log_file_path = "/tmp/pwn-ai-#{session}.json" if level == :learning
          log_file = File.open(log_file_path, 'w')
        else
          require 'stringio'
          log_file_path = File.join(Dir.home, '.pwn', 'logs', 'pwn.log')
          log_file = StringIO.new
        end

        # Leave 10 "old" log files where
        # each file is ~ 1,024,000 bytes
        logger = Logger.new(
          log_file,
          10,
          1_024_000
        )
        logger.datetime_format = datetime_str

        case level
        when :debug
          logger.level = Logger::DEBUG
        when :error
          logger.level = Logger::ERROR
          exit_gracefully = true unless driver_name == 'pwn'
          puts "\nERROR: See #{log_file_path} for more details." if driver_name == 'pwn'
        when :fatal
          logger.level = Logger::FATAL
          puts "\n FATAL ERROR: See #{log_file_path} for more details." if driver_name == 'pwn'
        when :info, :learning
          logger.level = Logger::INFO
        when :unknown
          logger.level = Logger::UNKNOWN
        when :warn
          logger.level = Logger::WARN
        else
          level_error = "ERROR: Invalid log level. Valid options are:\n"
          level_error += ":debug\n:error\n:fatal\n:info\n:learning\n:unknown\n:warn\n"
          raise level_error
        end

        if level == :learning
          log_event = msg
          logger.formatter = proc do |_severity, _datetime, _progname, learning_arr|
            JSON.pretty_generate(
              learning_data: learning_arr
            )
          end
        else
          log_event = "driver: #{driver_name}"

          if msg.instance_of?(Interrupt)
            logger.level = Logger::WARN
            note_interrupt!(where: 'CTRL+C', which_self: which_self) if debug_enabled?
            if driver_name == 'pwn'
              log_event += ' => CTRL+C Detected.'
            else
              log_event += ' => CTRL+C Detected...Exiting Session.'
              exit_gracefully = true unless driver_name == 'pwn'
            end
          else
            log_event += " => #{PWN::Redaction.redact(value: msg)}"
            if msg.respond_to?('backtrace') && !msg.instance_of?(Errno::ECONNRESET)
              log_event += " => \n\t#{Array(msg.backtrace).join("\n\t")}"
              log_event += "\n\n\n"
            end
          end
        end

        logger.add(logger.level, PWN::Redaction.redact(value: log_event), PWN::Redaction.redact(value: which_self))
        unless level == :learning
          require File.expand_path('../../../lib/pwn/ai/sessions/cleanup', __dir__)
          PWN::AI::Sessions::Cleanup.append_log(path: log_file_path, bytes: log_file.string)
        end
        logger.close
      rescue Interrupt
        note_interrupt!(where: 'CTRL+C', which_self: self) if debug_enabled?
        puts "\n#{self}.#{__method__} => Goodbye."
      rescue StandardError => e
        raise e
      end

      public_class_method def self.debug_enabled?(opts = {})
        return @debug_enabled == true if opts.is_a?(Hash)

        @debug_enabled == true
      end

      public_class_method def self.debug_log_path(opts = {})
        return @debug_path if opts.is_a?(Hash)

        @debug_path
      end

      # Open a debug session. Request traces go to
      # /tmp/pwn-ai-DEBUG-<session_id>-RN.log via next_request_log!.
      # opts[:path] is a test override that writes to one file.
      public_class_method def self.start_debug(opts = {})
        want_trace = opts[:trace] == true
        if debug_enabled? && opts[:path].to_s.empty?
          @debug_tee = opts[:tee] if opts.key?(:tee)
          sid = sanitize_debug_session_id(session_id: opts[:session_id])
          @debug_session_id = sid unless sid.empty?
          @debug_step_io = opts[:step_io] if opts.key?(:step_io)
          apply_trace!(trace: want_trace, prefixes: opts[:prefixes]) if want_trace
          return @debug_path
        end

        stop_trace! if @debug_tp
        path = opts[:path].to_s
        @debug_tee = opts[:tee]
        @debug_tui_quiet = false
        @debug_enabled = true
        @debug_session_id = sanitize_debug_session_id(session_id: opts[:session_id])
        @debug_req_n = 0
        @debug_request_open = false
        @debug_step_io = opts[:step_io]
        if path.empty?
          close_debug_file!
          @debug_path = nil
        else
          open_debug_file!(path: path)
        end
        apply_trace!(trace: want_trace, prefixes: opts[:prefixes])
        install_stderr_tee!
        progress(msg: 'debug session start', which_self: self) if @debug_file
        @debug_path
      end

      public_class_method def self.trace_enabled?
        @debug_trace == true
      end

      public_class_method def self.debug_dir(opts = {})
        override = opts[:dir] || ENV.fetch('PWN_DEBUG_DIR', nil)
        return override.to_s unless override.to_s.empty?

        File.join(Dir.home, '.pwn', 'logs')
      end

      public_class_method def self.next_request_log!(opts = {})
        return unless debug_enabled?
        return @debug_path if @debug_request_open && opts[:force] != true

        sid = sanitize_debug_session_id(session_id: opts[:session_id])
        sid = @debug_session_id if sid.empty?
        sid = 'nosession' if sid.empty?
        @debug_session_id = sid
        n = next_debug_request_n(session_id: sid)
        dir = debug_dir
        FileUtils.mkdir_p(dir, mode: 0o700)
        path = File.join(dir, "pwn-ai-DEBUG-#{sid}-R#{n}.log")
        open_debug_file!(path: path)
        @debug_req_n = n
        @debug_request_open = true
        progress(msg: "request log R#{n} path=#{path}", which_self: self)
        path
      end

      public_class_method def self.finish_request_log!(opts = {})
        return unless debug_enabled?
        return unless @debug_request_open || opts[:force] == true

        bits = [
          "footer iter=#{opts[:iter].to_i}",
          "tools_called=#{opts[:tools_called].to_i}",
          "engine_s=#{opts[:engine_s].to_f.round(3)}",
          "final_chars=#{opts[:final_chars].to_i}"
        ]
        bits << "nested=#{opts[:nested]}" unless opts[:nested].to_s.empty?
        progress(msg: bits.join(' '), which_self: self)
        @debug_request_open = false
        @debug_path
      end

      public_class_method def self.stop_debug(opts = {})
        reason = opts[:reason].to_s if opts.is_a?(Hash)
        if debug_enabled?
          tail = reason.to_s.empty? ? 'debug session stop' : "debug session stop reason=#{reason}"
          progress(msg: tail, which_self: self)
        end
        stop_trace!
        path = @debug_path
        close_debug_file!
        @debug_path = nil
        @debug_session_id = nil
        @debug_req_n = nil
        @debug_request_open = false
        @debug_tee = nil
        @debug_tui_quiet = false
        @debug_enabled = false
        @debug_step = false
        @debug_step_io = nil
        remove_stderr_tee!
        path
      end

      # Ruby Thread.report_on_exception dumps IOError to $stderr. Clone that
      # (and any other stderr from pwn-ai) into the open RN request log.
      class DebugStderrTee
        def initialize(opts = {})
          @orig = opts[:orig] || $stderr
        end

        def write(*args)
          data = args.join
          begin
            @orig.write(data) if @orig.respond_to?(:write)
          rescue StandardError
            nil
          end
          PWN::Log::Log.capture_stderr!(text: data)
          data.bytesize
        end

        def <<(obj)
          write(obj.to_s)
          self
        end

        def puts(*args)
          if args.empty?
            write("\n")
          else
            args.each { |a| write("#{a}\n") }
          end
          nil
        end

        def print(*args)
          write(args.join)
          nil
        end

        def flush
          @orig.flush if @orig.respond_to?(:flush)
          self
        end

        def tty?
          @orig.respond_to?(:tty?) && @orig.tty?
        end

        def fileno
          @orig.fileno if @orig.respond_to?(:fileno)
        end

        def close
          nil
        end

        def closed?
          false
        end

        def sync
          @orig.respond_to?(:sync) ? @orig.sync : true
        end

        def sync=(val)
          @orig.sync = val if @orig.respond_to?(:sync=)
          val
        end

        def to_io
          @orig.respond_to?(:to_io) ? @orig.to_io : @orig
        end

        def respond_to_missing?(mid, include_all = false)
          @orig.respond_to?(mid, include_all)
        end

        def method_missing(mid, ...)
          @orig.public_send(mid, ...)
        end
      end

      public_class_method def self.capture_stderr!(opts = {})
        return unless debug_enabled?
        return if Thread.current[:pwn_log_stderr]

        return if @stderr_redaction_overflow

        text = stderr_text(text: opts[:text])
        return if text.empty?
        return if spinner_frame?(text: text) && (@stderr_redaction_buffer.to_s.empty? || !text.strip.empty?)

        Thread.current[:pwn_log_stderr] = true
        begin
          io = @debug_file
          return if io.nil? || (io.respond_to?(:closed?) && io.closed?)

          # A write can end in the middle of a UTF-8 character or an ANSI escape.
          @stderr_redaction_buffer = @stderr_redaction_buffer.to_s.b + text.b
          buffer = @stderr_redaction_buffer
          if buffer.bytesize > 65_536
            clean = PWN::Redaction.token(kind: 'stream', value: buffer)
            @stderr_redaction_overflow = true
          else
            # A write may split a JWT/header; PEM bodies may span many writes.
            return unless buffer.end_with?("\n")

            buffer = stderr_text(text: buffer).scrub.gsub(/\e\[[0-9;]*m/, '')
            return if buffer.match?(/-----BEGIN [A-Z ]*PRIVATE KEY-----/) && !buffer.match?(/-----END [A-Z ]*PRIVATE KEY-----/)

            clean = sanitize_debug_text(text: buffer)
          end
          @stderr_redaction_buffer = ''
          return if clean.strip.empty?
          return if spinner_frame?(text: clean)

          io.write(clean.end_with?("\n") ? clean : "#{clean}\n")
          io.flush
        rescue StandardError
          nil
        ensure
          Thread.current[:pwn_log_stderr] = false
        end
        clean
      end

      private_class_method def self.stderr_text(opts = {})
        text = opts[:text].to_s
        return text.dup.force_encoding(Encoding::UTF_8) if text.encoding == Encoding::BINARY
        return text if text.encoding == Encoding::UTF_8

        text.encode(Encoding::UTF_8, invalid: :replace, undef: :replace)
      end

      # Spinner frames stay on the TTY; an incomplete character isn't a frame.
      public_class_method def self.spinner_frame?(opts = {})
        raw = stderr_text(text: opts[:text])
        return false if raw.empty? || !raw.valid_encoding?

        stripped = raw.gsub(/\e\[[0-9;?]*[A-Za-z]/, '').delete("\r").delete("\b")
        stripped = stripped.gsub(/[\u2800-\u28FF]/, '')
        stripped.strip.empty?
      end

      public_class_method def self.raw_stderr(opts = {})
        return @debug_stderr_orig if opts.is_a?(Hash) && @debug_stderr_orig

        $stderr
      end

      private_class_method def self.install_stderr_tee!(opts = {})
        return if opts[:skip]
        return if defined?(@debug_stderr_tee) && @debug_stderr_tee && $stderr.equal?(@debug_stderr_tee)

        @debug_stderr_orig = $stderr
        @debug_stderr_tee = DebugStderrTee.new(orig: $stderr)
        $stderr = @debug_stderr_tee
        @debug_stderr_tee
      end

      private_class_method def self.remove_stderr_tee!(opts = {})
        return if opts[:skip]
        return unless @debug_stderr_tee

        $stderr = @debug_stderr_orig if $stderr.equal?(@debug_stderr_tee)
        @debug_stderr_tee = nil
        @debug_stderr_orig = nil
      end

      private_class_method def self.sanitize_debug_session_id(opts = {})
        opts[:session_id].to_s.gsub(/[^A-Za-z0-9._-]/, '_')[0, 80]
      end

      private_class_method def self.next_debug_request_n(opts = {})
        sid = sanitize_debug_session_id(session_id: opts[:session_id])
        max_n = 0
        Dir.glob(File.join(debug_dir, "pwn-ai-DEBUG-#{sid}-R*.log")).each do |p|
          n = p[/-R(\d+)\.log\z/, 1].to_i
          max_n = n if n > max_n
        end
        max_n + 1
      end

      private_class_method def self.close_debug_file!(opts = {})
        return if opts[:skip]

        begin
          unless @debug_file.nil? || @debug_file.closed?
            @debug_file.puts(PWN::Redaction.token(kind: 'stream', value: @stderr_redaction_buffer)) unless @stderr_redaction_buffer.to_s.empty?
            @debug_file.close
            @debug_lease&.close
            @debug_lease = nil
            if @debug_path.to_s.start_with?("#{File.join(Dir.home, '.pwn', 'logs')}/")
              require File.expand_path('../../../lib/pwn/ai/sessions/cleanup', __dir__)
              PWN::AI::Sessions::Cleanup.register_disposable(path: @debug_path, category: 'logs')
            end
          end
        rescue StandardError
          nil
        ensure
          @debug_lease&.close
          @debug_lease = nil
        end
        @debug_file = nil
        @stderr_redaction_buffer = ''
        @stderr_redaction_overflow = false
      end

      private_class_method def self.open_debug_file!(opts = {})
        path = opts[:path].to_s
        return if path.empty?

        close_debug_file!
        FileUtils.mkdir_p(File.dirname(path))
        @debug_lease = File.open("#{path}.lease", File::RDWR | File::CREAT | File::NOFOLLOW, 0o600)
        @debug_lease.flock(File::LOCK_EX)
        io = File.open(path, 'a', 0o600)
        io.chmod(0o600)
        io.sync = true
        @debug_file = io
        @debug_path = path
        path
      rescue SystemCallError, IOError
        io&.close
        close_debug_file!
        @debug_path = nil
        raise
      end

      public_class_method def self.quiet_tui!(opts = {})
        return if opts[:skip]

        @debug_tui_quiet = true
      end

      public_class_method def self.loud_tui!(opts = {})
        return if opts[:skip]

        @debug_tui_quiet = false
      end

      # One progress line to the debug file and the TUI tee (same payload).
      public_class_method def self.progress(opts = {})
        return false unless debug_enabled?
        return false if Thread.current[:pwn_log_progress]

        Thread.current[:pwn_log_progress] = true
        msg = sanitize_debug_text(text: opts[:msg].to_s)
        which = opts[:which_self] || self
        line = format_progress(
          msg: msg,
          which_self: which,
          keep_newlines: opts[:keep_newlines],
          cap: opts[:cap]
        )
        begin
          @debug_file&.puts(line)
          @debug_file&.flush
        rescue StandardError
          nil
        end
        tee = opts.key?(:tee) ? opts[:tee] : @debug_tee
        if !@debug_tui_quiet && tee.respond_to?(:puts)
          begin
            tee.puts(color_progress(line: line))
            tee.flush if tee.respond_to?(:flush)
            $stdout.flush if $stdout.respond_to?(:flush)
          rescue StandardError
            nil
          end
        end
        true
      ensure
        Thread.current[:pwn_log_progress] = false
      end

      public_class_method def self.note_interrupt!(opts = {})
        return false unless debug_enabled?

        where = opts[:where].to_s
        where = 'CTRL+C' if where.empty?
        # CTRL+C can land mid-progress (HTTP spinner tee, tool row mirror).
        # Clear the reentrancy latch so the Interrupt stamp always lands in the
        # open RN file before the ensure footer / process unwind.
        Thread.current[:pwn_log_progress] = false
        at = Time.now
        local_ts = at.strftime('%Y-%m-%d %H:%M:%S.%L%z')
        msg = "Interrupt #{where} at=#{at.utc.iso8601(3)}"
        which = opts[:which_self] || self
        # Prefer the normal DEBUG stamp path; fall back to a direct file write
        # if progress is still unavailable for any reason.
        ok = progress(msg: msg, which_self: which)
        unless ok
          begin
            who = which.is_a?(Module) ? (which.name || which.to_s) : which.to_s
            line = "[DEBUG #{local_ts}] #{who} #{msg}".strip
            @debug_file&.puts(sanitize_debug_text(text: line))
            @debug_file&.flush
            ok = true
          rescue StandardError
            ok = false
          end
        end
        # Also clone the operator-facing TUI shape into the RN file.
        mirror_tui!(msg: "[ #{local_ts} → pwn-ai → Interrupt ] #{where}")
        ok
      end

      public_class_method def self.note_exception!(opts = {})
        return false unless debug_enabled?

        err = opts[:error]
        return false unless err.respond_to?(:message)

        where = opts[:where].to_s
        where = 'Loop.run' if where.empty?
        bt = Array(err.backtrace).join("\n")
        # A provider refusal explains itself only in its response: the status,
        # the edge/request headers and the whole body ride along, redacted.
        http = ''
        if defined?(PWN::AI::HttpRetry) && PWN::AI::HttpRetry.respond_to?(:response_detail)
          detail = PWN::AI::HttpRetry.response_detail(error: err)
          http = "\nhttp_status=#{detail[:status]} http_headers=#{detail[:headers].inspect}\nhttp_body=#{detail[:body]}" if detail
        end
        progress(
          msg: "exception #{where} #{err.class}: #{err.message}#{http}\n#{bt}",
          which_self: opts[:which_self] || self,
          keep_newlines: true,
          cap: 0
        )
      end

      # Clone operator-visible TUI rows into the open RN request log (no ANSI).
      # Used for [ ts → pwn-ai → tool ] / → result / task briefs so the file
      # matches what the operator saw without needing a TracePoint dump.
      public_class_method def self.mirror_tui!(opts = {})
        return unless debug_enabled?
        return unless opts.is_a?(Hash)

        text = opts[:msg].to_s
        text = text.gsub(/\e\[[0-9;]*m/, '')
        text = sanitize_debug_text(text: text)
        return if text.strip.empty?

        begin
          io = @debug_file
          return if io.nil? || (io.respond_to?(:closed?) && io.closed?)

          io.write(text.end_with?("\n") ? text : "#{text}\n")
          io.flush
        rescue StandardError
          return
        end
        text
      end

      # cap is opt-in: progress lines are written whole unless a caller passes a
      # positive cap, so /debug and /trace keep the complete context.
      private_class_method def self.format_progress(opts = {})
        cap = opts[:cap].to_i
        msg = opts[:msg].to_s
        msg = msg.tr("\n", ' ') unless opts[:keep_newlines]
        msg = msg[0, cap] if cap.positive? && msg.length > cap
        which = opts[:which_self]
        who = if which.is_a?(Module)
                (which.name || which.to_s).to_s
              else
                which.to_s
              end
        ts = Time.now.strftime('%Y-%m-%d %H:%M:%S.%L%z')
        bits = ["[DEBUG #{ts}]"]
        bits << who unless who.empty?
        bits << msg unless msg.empty?
        sanitize_debug_text(text: bits.join(' '))
      end

      private_class_method def self.color_progress(opts = {})
        line = opts[:line].to_s
        "\e[35m#{line}\e[0m"
      end

      private_class_method def self.trace_module_name(opts = {})
        tp = opts[:tp]
        return '' unless tp

        mod = tp.self.is_a?(Module) ? tp.self : tp.defined_class
        name = if mod.respond_to?(:name) && mod.name
                 mod.name
               else
                 mod.to_s
               end
        name.to_s.sub(/\A#<Class:(.+?)>\z/, '\1')
      end

      private_class_method def self.secret_key?(opts = {})
        opts[:key].to_s.match?(SECRET_KEY_RX)
      end

      private_class_method def self.opaque_secret?(opts = {})
        return false unless opts[:key].to_s == 'value'

        val = opts[:value]
        return false unless val.is_a?(String)
        return false if val.length < 24

        val.match?(%r{\A[A-Za-z0-9\-_/=+.]+\z})
      end

      private_class_method def self.sanitize_debug_text(opts = {})
        PWN::Redaction.redact(value: opts[:text].to_s)
      end

      private_class_method def self.inspect_debug(opts = {})
        val = opts[:value]
        key = opts[:key]
        return PWN::Redaction::CONSTANT_MASK if key.to_s.match?(PWN::Redaction::MASKED_FIELD)
        return PWN::Redaction.token(kind: 'credential', value: val.to_s) if secret_key?(key: key)
        return PWN::Redaction.token(kind: 'opaque', value: val) if opaque_secret?(key: key, value: val)
        return format_debug_hash(hash: val) if val.is_a?(Hash)
        return sanitize_debug_text(text: val) if val.is_a?(String) && val.match?(SECRET_VALUE_RX)

        val = PWN::Redaction.redact(value: val) if val.is_a?(Array)
        # Request logs are the troubleshooting record: values are redacted,
        # never shortened, so a trace shows the whole request, prompt and
        # tool arguments the model actually saw.
        sanitize_debug_text(text: val.inspect)
      rescue StandardError
        "#<#{val.class}>"
      end

      private_class_method def self.format_debug_hash(opts = {})
        hash = opts[:hash]
        return '{}' unless hash.is_a?(Hash)

        parts = hash.map do |k, v|
          "#{k}: #{inspect_debug(value: v, key: k)}"
        end
        "{#{parts.join(', ')}}"
      end

      private_class_method def self.trace_arguments(opts = {})
        tp = opts[:tp]
        return '' unless tp

        bind = tp.binding
        parts = []
        Array(tp.parameters).each do |kind, name|
          next if name.nil?
          next if %i[rest keyrest block].include?(kind)
          next unless bind.local_variable_defined?(name)

          val = bind.local_variable_get(name)
          if name == :opts && val.is_a?(Hash)
            rendered = format_debug_hash(hash: val)
            return rendered == '{}' ? '' : rendered
          end

          parts << "#{name}=#{inspect_debug(value: val, key: name)}"
        end
        parts.join(', ')
      rescue StandardError
        ''
      end

      private_class_method def self.format_trace_call(opts = {})
        tp = opts[:tp]
        klass = trace_module_name(tp: tp)
        meth = tp.method_id
        label = "#{klass}.#{meth}"
        # Trace reply stages by name only: even inspecting the signal can expose presentation data.
        return label if %w[PWN::AI::Agent::Loop::DisplayReply PWN::AI::Agent::Loop::ReplyWindow].include?(klass)
        return label if klass == 'PWN::AI::Agent::Loop' && %i[finish_display_reply empty_final_nudge].include?(meth)

        args = trace_arguments(tp: tp)
        args.to_s.empty? ? label : "#{label}(#{args})"
      end

      private_class_method def self.traceable?(opts = {})
        tp = opts[:tp]
        return false if tp&.method_id == :cancel_requested? && tp.defined_class.name == 'PWN::AI::Agent::Loop::ProviderWindow'

        prefixes = opts[:prefixes] || DEFAULT_TRACE_PREFIXES
        name = trace_module_name(tp: tp)
        return false if name.empty?
        return false if TRACE_SKIP_PREFIXES.any? { |p| name.start_with?(p) }
        return false unless prefixes.any? { |p| name.start_with?(p) }
        return false if TRACE_SKIP_METHODS.include?(tp.method_id)
        # These calls inspect stored mistake rows, not failures in the current request.
        return false if name == 'PWN::AI::Agent::Loop' && %i[mistake_ts budget_hit?].include?(tp.method_id)

        true
      end

      public_class_method def self.start_trace!(opts = {})
        return @debug_tp if @debug_tp && opts.is_a?(Hash)

        prefixes = Array(opts[:prefixes] || DEFAULT_TRACE_PREFIXES).map(&:to_s)
        prefixes = DEFAULT_TRACE_PREFIXES if prefixes.empty?
        @debug_tp = TracePoint.new(:call) do |tp|
          next unless debug_enabled?
          next unless traceable?(tp: tp, prefixes: prefixes)

          progress(
            msg: format_trace_call(tp: tp),
            which_self: ''
          )
        rescue StandardError
          nil
        end
        @debug_tp.enable
        @debug_trace = true
        @debug_tp
      end

      public_class_method def self.stop_trace!(opts = {})
        return if opts[:skip]

        @debug_tp&.disable
        @debug_tp = nil
        @debug_trace = false
        @debug_step = false
      end

      public_class_method def self.wait_trace_step!(opts = {})
        return unless debug_enabled?
        return unless @debug_step
        return if opts[:nested]

        io = @debug_step_io || $stdin
        return unless io.respond_to?(:gets)
        return if io.equal?($stdin) && !$stdin.tty?

        label = opts[:label].to_s
        label = 'loop' if label.empty?
        progress(msg: "trace step #{label} — Press ENTER to Continue...", which_self: self, tee: nil)
        prompt_trace_enter!
        io.gets
        true
      rescue StandardError
        nil
      end

      private_class_method def self.prompt_trace_enter!(opts = {})
        return if opts[:skip]

        tee = @debug_tee
        return unless tee.respond_to?(:puts)

        tee.print("\e[31mPress ENTER to Continue...\e[0m")
        tee.flush if tee.respond_to?(:flush)
        $stdout.flush if $stdout.respond_to?(:flush)
      rescue StandardError
        nil
      end

      private_class_method def self.apply_trace!(opts = {})
        if opts[:trace]
          @debug_step = true
          start_trace!(prefixes: opts[:prefixes])
          @debug_trace = true
        else
          @debug_step = false
        end
      end

      # Author(s):: 0day Inc. <support@0dayinc.com>

      public_class_method def self.authors
        "AUTHOR(S):
          0day Inc. <support@0dayinc.com>
        "
      end

      # Display Usage for this Module

      public_class_method def self.help
        puts "USAGE:
          # Run append and return its result
          #{self}.append(
            level: 'required - level value consumed by #append',
            msg: 'optional - msg value consumed by #append',
            which_self: 'optional - which self value consumed by #append'
          )

          # Run debug enabled and return its result
          #{self}.debug_enabled?

          # Run debug log path and return its result
          #{self}.debug_log_path

          # Open a debug session. Request traces go to
          #{self}.start_debug(
            trace: 'optional - trace value consumed by #start_debug',
            path: 'required - filesystem path to read or write',
            tee: 'optional - tee value consumed by #start_debug',
            session_id: 'optional - session id value consumed by #start_debug',
            step_io: 'optional - step io value consumed by #start_debug',
            prefixes: 'optional - prefixes value consumed by #start_debug'
          )

          # Run trace enabled and return its result
          #{self}.trace_enabled?

          # Directory for request debug logs under PWN_DEBUG_DIR or ~/.pwn/logs.
          #{self}.debug_dir(
            dir: 'optional - override directory instead of PWN_DEBUG_DIR / ~/.pwn/logs'
          )

          # Run next request log and return its result
          #{self}.next_request_log!(
            force: 'optional - force value consumed by #next_request_log!',
            session_id: 'optional - session id value consumed by #next_request_log!'
          )

          # Run finish request log and return its result
          #{self}.finish_request_log!(
            force: 'optional - force value consumed by #finish_request_log!',
            iter: 'optional - iter value consumed by #finish_request_log!',
            tools_called: 'optional - tools called value consumed by #finish_request_log!',
            engine_s: 'optional - engine s value consumed by #finish_request_log!',
            final_chars: 'optional - final chars value consumed by #finish_request_log!',
            nested: 'optional - nested value consumed by #finish_request_log!'
          )

          # Run stop debug and return its result
          #{self}.stop_debug(
            reason: 'required - reason value consumed by #stop_debug'
          )

          # Run capture stderr and return its result
          #{self}.capture_stderr!(
            text: 'required - text value consumed by #capture_stderr!'
          )

          # Spinner frames stay on the TTY; never persist them in the RN log
          #{self}.spinner_frame?(
            text: 'optional - text value consumed by #spinner_frame?'
          )

          # Run raw stderr and return its result
          #{self}.raw_stderr

          # Run quiet tui and return its result
          #{self}.quiet_tui!(
            skip: 'optional - skip value consumed by #quiet_tui!'
          )

          # Run loud tui and return its result
          #{self}.loud_tui!(
            skip: 'optional - skip value consumed by #loud_tui!'
          )

          # One progress line to the debug file and the TUI tee (same payload)
          #{self}.progress(
            msg: 'optional - msg value consumed by #progress',
            which_self: 'optional - which self value consumed by #progress (defaults to self)',
            keep_newlines: 'optional - keep newlines value consumed by #progress',
            cap: 'optional - cap value consumed by #progress',
            tee: 'optional - tee value consumed by #progress'
          )

          # Run note interrupt and return its result
          #{self}.note_interrupt!(
            where: 'required - where value consumed by #note_interrupt!',
            which_self: 'optional - which self value consumed by #note_interrupt! (defaults to self)'
          )

          # Run note exception and return its result
          #{self}.note_exception!(
            error: 'optional - error value consumed by #note_exception!',
            where: 'required - where value consumed by #note_exception!',
            which_self: 'optional - which self value consumed by #note_exception! (defaults to self)'
          )

          # Clone operator-visible TUI rows into the open RN request log (no ANSI)
          #{self}.mirror_tui!(
            msg: 'optional - msg value consumed by #mirror_tui!'
          )

          # Run start trace and return its result
          #{self}.start_trace!(
            prefixes: 'optional - prefixes value consumed by #start_trace!'
          )

          # Run stop trace and return its result
          #{self}.stop_trace!(
            skip: 'optional - skip value consumed by #stop_trace!'
          )

          # Run wait trace step and return its result
          #{self}.wait_trace_step!(
            nested: 'optional - nested value consumed by #wait_trace_step!',
            label: 'required - label value consumed by #wait_trace_step!'
          )

          # Print the AUTHOR(S) string for this module.
          #{self}.authors
        "
        constants.sort
      end
    end
  end
end
