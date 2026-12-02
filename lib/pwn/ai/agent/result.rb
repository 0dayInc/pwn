# frozen_string_literal: true

require 'json'
require 'base64'

module PWN
  module AI
    module Agent
      # Conditioning applied to every tool result before it re-enters the
      # conversation as a role:'tool' message: lossless paging + credential
      # redaction. Keeps the context window bounded and avoids leaking
      # PWN::Config::Env credentials back into the model.
      module Result
        DEFAULT_MAX       = 24_000
        LOCAL_DEFAULT_MAX = 4_000

        # Generic high-confidence credential shapes scrubbed from tool
        # output regardless of PWN::Config::Env contents. Built via concatenation
        # so nothing token-shaped appears as a literal in this source file.
        REDACT_PATTERNS = [
          Regexp.new(%w[s k - [A-Za-z0-9]{20,}].join),                        # OpenAI-style
          Regexp.new(%w[x o x [baprs]-[A-Za-z0-9-]{10,}].join),               # Slack
          Regexp.new(%w[g h [pousr]_[A-Za-z0-9]{36,}].join),                  # GitHub PAT
          Regexp.new(%w[A K I A [0-9A-Z]{16}].join),                          # AWS access key id
          Regexp.new(%w[A I z a [A-Za-z0-9_-]{35}].join),                     # Google API key
          Regexp.new(
            '-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----',
            Regexp::MULTILINE
          )
        ].freeze

        SENSITIVE_KEYS = %i[api_key key pass password psk token secret bearer].freeze

        # Supported Method Parameters::
        # safe = PWN::AI::Agent::Result.condition(
        #   content: 'required - String returned by Dispatch.call',
        #   entry: 'optional - Registry::Entry (used for max_chars; nil → DEFAULT_MAX)'
        # )

        public_class_method def self.condition(opts = {})
          raw = opts[:content].to_s
          utf = raw.dup.force_encoding(Encoding::UTF_8)
          content = utf.valid_encoding? ? utf : raw
          content = JSON.generate(spill_summary(content: content, session_id: opts[:session_id], entry: opts[:entry])) if content.bytesize > token_limit(entry: opts[:entry]) || !utf.valid_encoding?
          redact(content: content)
        end

        # Preserve the original handler result before redaction/quarantine.
        public_class_method def self.page(opts = {})
          value = opts[:value]
          if value.is_a?(String)
            utf = value.dup.force_encoding(Encoding::UTF_8)
            safe_value = utf.valid_encoding? ? utf : value
            content = safe_value
          else
            safe_value = transport_value(value: value)
            content = JSON.generate(safe_value)
          end
          return safe_value if content.bytesize <= token_limit(entry: opts[:entry]) && content.dup.force_encoding('UTF-8').valid_encoding?

          summary = spill_summary(content: content, session_id: opts[:session_id], entry: opts[:entry])
          summary[:serialization] = value.is_a?(String) ? 'raw' : 'json (binary strings use encoding/base64 wrappers)'
          if value.is_a?(Hash)
            %w[success ok exit exit_code exit_status timed_out error code].each do |key|
              next unless value.key?(key.to_sym) || value.key?(key)

              field = value.key?(key.to_sym) ? value[key.to_sym] : value[key]
              summary[key.to_sym] = field if [true, false, nil].include?(field) || field.is_a?(Numeric) || (field.is_a?(String) && field.bytesize <= 128)
            end
          end
          summary
        end

        # Retag binary strings whose bytes are already UTF-8. JSON.generate
        # refuses ASCII-8BIT bytes at or above 0x80, including a leading \xE2.
        public_class_method def self.utf8_text(opts = {})
          utf = opts[:text].to_s.dup.force_encoding(Encoding::UTF_8)
          utf.valid_encoding? ? utf : utf.scrub
        end

        public_class_method def self.utf8_value(opts = {})
          value = opts[:value]
          depth = opts.fetch(:depth, 0)
          return value if depth >= 100

          case value
          when String then utf8_text(text: value)
          when Hash
            value.each_with_object({}) do |(key, item), out|
              out[key.is_a?(String) ? utf8_text(text: key) : key] = utf8_value(value: item, depth: depth + 1)
            end
          when Array then value.map { |item| utf8_value(value: item, depth: depth + 1) }
          else value
          end
        end

        # A byte is a conservative token upper bound; never assume four bytes
        # per token for arbitrary strings/hex/binary dumps. No tokenizer needed.
        public_class_method def self.token_limit(opts = {})
          configured = PWN::Config::Env.dig(:ai, :agent, :artifact_max_tokens).to_i if defined?(PWN::Config::Env)
          limit = configured.to_i.positive? ? configured : [default_max / 4, context_floor].max
          cap = opts[:entry]&.max_chars.to_i
          limit = [limit, cap].min if cap.positive?
          [limit, 1024].max
        end

        # Local engines declare their context window (ollama num_ctx, default
        # 32 768 tokens). One sixteenth of it is the least a tool result may
        # keep inline: at the shipped result_max of 4 000 chars the old budget
        # was 1 000 bytes against a 32k window, so every HTTP response, scan
        # listing and skill text spilled to artifacts the model then paged
        # through. Only an explicit ai.agent.artifact_max_tokens overrides it.
        public_class_method def self.context_floor
          return 0 unless defined?(PWN::Config::Env)

          engine = PWN::Config::Env.dig(:ai, :active)
          engine = engine.to_s.downcase.to_sym unless engine.nil?
          return 0 unless %i[ollama openwebui].include?(engine)

          num_ctx = (PWN::Config::Env.dig(:ai, :providers, engine, :num_ctx) || PWN::Config::Env.dig(:ai, engine, :num_ctx)).to_i
          num_ctx = 32_768 unless num_ctx.positive?
          (num_ctx / 16).clamp(0, 8_192)
        rescue StandardError
          0
        end

        # Bytes per artifact_read page. The read envelope (handle, path, sha256,
        # offsets, base64 body at 4/3 or JSON-escaped text) must itself stay
        # under token_limit or the page would spill again; ~450 bytes of
        # metadata plus a 3/2 escaping allowance leaves 384 bytes at the 1024
        # local floor and 2048 for frontier budgets. The old /8 formula left
        # local engines 32 bytes per page, 142 reads for a 4.5 KB curl result.
        public_class_method def self.page_length
          ((token_limit - 448) * 2 / 3).clamp(256, 2048)
        end

        # Bytes of the spilled result shown inline beside the handle, sized so
        # the spill summary itself stays well under token_limit — the entry's
        # own cap when the registry entry carries a smaller one.
        public_class_method def self.preview_length(opts = {})
          ((token_limit(entry: opts[:entry]) - 640) / 2).clamp(32, 768)
        end

        private_class_method def self.spill_summary(opts = {})
          content = opts[:content]
          artifact = PWN::Runtime::ArtifactRegistry.spill(bytes: content, session_id: opts[:session_id] || Thread.current[:pwn_session_id] || 'default')
          {
            artifact: artifact,
            summary: 'Full result saved without truncation. Use artifact_read(handle, offset, length) or artifact_grep(handle, regex); offsets are bytes.',
            preview: redact(content: content.byteslice(0, preview_length(entry: opts[:entry])).to_s.dup.force_encoding('UTF-8').scrub)
          }
        end

        private_class_method def self.transport_value(opts = {})
          value = opts[:value]
          depth = opts.fetch(:depth, 0)
          # Match JSON.generate's default container limit before Ruby recursion
          # can overflow. Cycles necessarily reach this bound as well.
          raise JSON::NestingError, 'tool result exceeds JSON nesting limit (100)' if depth >= 100 && (value.is_a?(Hash) || value.is_a?(Array))

          case value
          when Hash then value.transform_values { |v| transport_value(value: v, depth: depth + 1) }
          when Array then value.map { |v| transport_value(value: v, depth: depth + 1) }
          when String
            value.dup.force_encoding('UTF-8').valid_encoding? ? value.dup.force_encoding('UTF-8') : { encoding: 'base64', body: Base64.strict_encode64(value) }
          else value
          end
        end

        # Engine-aware default: ollama keeps history inside a tight num_ctx;
        # a 24k tool dump on every call eats the window before useful work.
        # Override via PWN::Config::Env[:ai][:providers][:ollama][:result_max].
        public_class_method def self.default_max
          eng = (PWN::Config::Env.dig(:ai, :active) if defined?(PWN::Config::Env)).to_s.downcase.to_sym
          if %i[ollama openwebui].include?(eng)
            v = (PWN::Config::Env.dig(:ai, :providers, eng, :result_max) || PWN::Config::Env.dig(:ai, eng, :result_max) if defined?(PWN::Config::Env))
            return v.to_i if v.to_i.positive?

            return LOCAL_DEFAULT_MAX
          end
          DEFAULT_MAX
        rescue StandardError
          DEFAULT_MAX
        end

        # Supported Method Parameters::
        # safe = PWN::AI::Agent::Result.redact(
        #   content: 'required - String to scrub of credential-shaped substrings'
        # )

        public_class_method def self.redact(opts = {})
          out = opts[:content].to_s.dup
          env_credential_values.each do |val|
            next if val.to_s.length < 6

            out = out.gsub(val.to_s, '<<<REDACTED>>>')
          end
          REDACT_PATTERNS.each { |re| out = out.gsub(re, '<<<REDACTED>>>') }
          out
        end

        private_class_method def self.env_credential_values
          return [] unless defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash)

          collect(hash: PWN::Config::Env)
        rescue StandardError
          []
        end

        private_class_method def self.collect(opts = {})
          hash = opts[:hash] || {}
          acc = opts[:acc] || []
          pending = [hash.each_pair]
          seen = {}.compare_by_identity
          seen[hash] = true
          until pending.empty?
            begin
              k, v = pending.last.next
            rescue StopIteration
              pending.pop
              next
            end
            if v.is_a?(Hash)
              next if seen[v]

              seen[v] = true
              pending << v.each_pair
            elsif SENSITIVE_KEYS.include?(k.to_s.downcase.to_sym) && v.is_a?(String) && !v.empty?
              acc << v
            end
          end
          acc
        end

        # Author(s):: 0day Inc. <support@0dayinc.com>

        public_class_method def self.authors
          "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
        end

        # Display Usage for this Module

        public_class_method def self.help
          puts "USAGE:
            # Run condition and return its result
            #{self}.condition(
              content: 'required - String returned by Dispatch.call',
              entry: 'optional - Registry::Entry (used for max_chars; nil → DEFAULT_MAX)',
              session_id: 'optional - session directory used for lossless spilled results'
            )

            # Preserve oversized handler results before redaction or quarantine.
            #{self}.page(
              value: 'required - original tool handler result to condition',
              entry: 'optional - registry entry with an inline size cap',
              session_id: 'optional - session directory for the saved result'
            )

            # Conservative byte-based token bound, configurable through ai.agent.artifact_max_tokens.
            #{self}.token_limit(entry: 'optional - registry entry imposing a smaller cap')

            # Least inline bytes a local engine keeps: its num_ctx / 16 (0 for hosted engines).
            #{self}.context_floor

            # Maximum page bytes with space reserved for response metadata.
            #{self}.page_length

            # Inline preview bytes kept beside a spilled result's handle.
            #{self}.preview_length(
              entry: 'optional - registry entry imposing a smaller cap'
            )

            # Retag a binary string whose bytes are already UTF-8, or scrub invalid bytes.
            #{self}.utf8_text(
              text: 'required - string that may be tagged ASCII-8BIT'
            )

            # Walk a tool or session value and retag every string before JSON.generate.
            #{self}.utf8_value(
              value: 'required - string, hash, or array that may contain binary-tagged text',
              depth: 'optional - nesting depth already walked; stops at 100'
            )

            # Engine-aware default: ollama keeps history inside a tight num_ctx;
            #{self}.default_max

            # Run redact and return its result
            #{self}.redact(
              content: 'required - String to scrub of credential-shaped substrings'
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
