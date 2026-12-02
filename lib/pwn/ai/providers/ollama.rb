# frozen_string_literal: true

require 'json'
require 'base64'
require 'securerandom'
require 'uri'
require 'pwn/ai/providers'

module PWN
  module AI
    module Providers
      # Direct client for a local/remote Ollama server REST API.
      # No API key is required for a stock ollama serve (http://127.0.0.1:11434).
      # Paths are native Ollama:
      #   GET  /api/tags
      #   POST /api/chat          (native tool_calls, options.num_ctx / num_predict)
      #   POST /api/embed
      #   POST /v1/chat/completions (OpenAI-compat shim)
      # Spec: https://github.com/ollama/ollama/blob/main/docs/api.md
      module Ollama
        DEFAULT_BASE_URI = 'http://127.0.0.1:11434'

        private_class_method def self.real_config_value?(opts = {})
          s = opts[:value].to_s.strip
          return false if s.empty?
          return false if s.match?(/\A(optional|required)\b/i)
          return false if s.match?(/REDACTED/i)
          return false if s.match?(/\A<{3}.*>{3}\z/)

          true
        end

        # Supported Method Parameters::
        # ollama_rest_call(
        #   http_method: 'optional HTTP method (defaults to GET)',
        #   rest_call: 'required rest call path relative to base_uri (e.g. api/chat)',
        #   params: 'optional params passed in the URI or HTTP Headers',
        #   http_body: 'optional HTTP body sent in HTTP methods that support it e.g. POST',
        #   timeout: 'optional timeout in seconds (defaults to 900)',
        #   spinner: 'optional - display spinner (defaults to false)'
        # )

        private_class_method def self.ollama_rest_call(opts = {})
          engine = PWN::AI::HttpRetry.provider_config(engine: :ollama)
          raise 'ERROR: Ollama engine hash not found in PWN::Config::Env[:ai][:providers][:ollama]. Run `pwn -Y default.yaml`, then `PWN::Config::Env` for usage.' if engine.nil?

          auth = PWN::AI::ProviderAuth.status(engine: :ollama, config: engine)
          raise ArgumentError, 'Ollama does not offer OAuth enrollment here. Use the local server without credentials, or configure ai.ollama.key for cloud or a proxy.' if auth == :unsupported

          base_uri = engine[:base_uri].to_s.strip
          base_uri = DEFAULT_BASE_URI if base_uri.empty? || base_uri.match?(/\A(optional|required)\b/i)
          base_uri = base_uri.chomp('/')

          # Stock ollama needs no key. Only attach Authorization when the operator
          # set a real key (e.g. reverse-proxy basic/JWT in front of ollama).
          token = real_config_value?(value: engine[:key]) ? engine[:key].to_s.strip : nil

          http_method = if opts[:http_method].nil?
                          :get
                        else
                          opts[:http_method].to_s.scrub.to_sym
                        end
          rest_call = opts[:rest_call].to_s.scrub.sub(%r{\A/}, '')
          params = opts[:params]

          headers = {
            content_type: 'application/json; charset=UTF-8'
          }
          headers[:authorization] = "Bearer #{token}" if token

          http_body = opts[:http_body]
          http_body ||= {}

          timeout = PWN::AI::HttpRetry.timeout_s(opts)
          max_attempts = PWN::AI::HttpRetry.max_attempts(opts)

          spinner = opts[:spinner] || false
          stream = http_body.is_a?(Hash) && http_body[:stream] == true

          browser_obj = PWN::HTTP::TransparentBrowser.open(browser_type: :rest)
          rest_client = browser_obj[:browser]::Request

          spin = PWN::Log::TTYSpinner.start if spinner

          retry_count = 0
          begin
            case http_method
            when :delete, :get
              headers[:params] = params
              response = rest_client.execute(
                method: http_method,
                url: "#{base_uri}/#{rest_call}",
                headers: headers,
                verify_ssl: true,
                timeout: timeout
              )

            when :post
              if http_body.key?(:multipart)
                headers[:content_type] = 'multipart/form-data'

                response = rest_client.execute(
                  method: http_method,
                  url: "#{base_uri}/#{rest_call}",
                  headers: headers,
                  payload: http_body,
                  verify_ssl: true,
                  timeout: timeout
                )
              elsif stream
                # RestClient :block_response yields ::Net::HTTPResponse; we must
                # drain the body ourselves. Ollama emits NDJSON (native /api/*)
                # or SSE data: lines (OpenAI-compat /v1/*). Assemble into a
                # single non-stream JSON body so callers keep JSON.parse + the
                # same :message / :choices shape.
                #
                # IMPORTANT: do NOT RestClient::Response.create(..., request=nil).
                # AbstractResponse#history calls request.redirection_history and
                # raises NoMethodError, which previously escaped as a confusing
                # failure (or, when swallowed upstream, an empty agent reply).
                #
                # ABSOLUTE DEADLINE: ::Net::HTTP read_timeout only fires on *idle*
                # gaps between chunks. A thinking model that dribbles tokens
                # forever never idles out. Enforce a wall-clock deadline
                # independent of chunk cadence.
                assembled = nil
                stream_err = nil
                deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout.to_f
                idle_timeout = [timeout.to_f, 120.0].min
                rest_client.execute(
                  method: http_method,
                  url: "#{base_uri}/#{rest_call}",
                  headers: headers,
                  payload: http_body.to_json,
                  verify_ssl: true,
                  open_timeout: [timeout.to_f, 30.0].min,
                  read_timeout: idle_timeout,
                  block_response: lambda do |http_resp|
                    buf = +''
                    bytes = 0
                    http_resp.read_body do |chunk|
                      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
                      if now > deadline
                        stream_err = "ERROR: Ollama stream absolute timeout after #{timeout}s for #{rest_call} (received #{bytes} bytes - model likely stuck in unbounded thinking; lower num_ctx / set num_predict)"
                        raise stream_err
                      end
                      buf << chunk
                      bytes += chunk.bytesize
                    end
                    code = http_resp.code.to_i
                    unless code.between?(200, 299)
                      stream_err = "ERROR: Ollama HTTP #{code} for #{rest_call}: #{buf.to_s[0, 800]}"
                      return
                    end
                    retag_stream_body!(buf: buf, tool_reply: http_body.key?(:tools))
                    if buf.to_s.strip.empty?
                      stream_err = "ERROR: Ollama empty stream body for #{rest_call} (HTTP #{code})"
                      return
                    end
                    assembled = assemble_ollama_stream(body: buf, rest_call: rest_call)
                  end
                )
                raise stream_err if stream_err
                raise "ERROR: Ollama stream produced no assembled body for #{rest_call}" if assembled.nil?

                response = assembled
              else
                response = rest_client.execute(
                  method: http_method,
                  url: "#{base_uri}/#{rest_call}",
                  headers: headers,
                  payload: http_body.to_json,
                  verify_ssl: true,
                  timeout: timeout
                )
              end

            else
              raise "Unsupported HTTP Method #{http_method} for #{self} Plugin"
            end
            response
          rescue RestClient::TooManyRequests => e
            retry_count += 1
            if retry_count >= max_attempts
              unless opts[:quiet]
                PWN::AI::HttpRetry.report_event(
                  label: 'ollama', which_self: self, quiet: opts[:quiet],
                  http_method: http_method, rest_call: rest_call,
                  extra: '429 retries exhausted', error: e
                )
              end
              raise
            end
            sleep(PWN::AI::HttpRetry.retry_after_s(response: e.response, retry_count: retry_count) + rand(0.3..5.0))
            retry
          rescue RestClient::Exceptions::Timeout => e
            retry_count += 1
            unless opts[:quiet]
              PWN::AI::HttpRetry.report_event(
                label: 'ollama', which_self: self, quiet: opts[:quiet],
                http_method: http_method, rest_call: rest_call,
                extra: "timeout=#{timeout}s attempt=#{retry_count}/#{max_attempts}", error: e
              )
            end
            retry if retry_count < max_attempts

            raise e if Thread.current[:pwn_provider_attempt_owner] || Thread.current[:pwn_session_title]

            nil
          rescue StandardError => e
            if PWN::AI::HttpRetry.retryable?(error: e) && retry_count + 1 < max_attempts
              retry_count += 1
              unless opts[:quiet]
                PWN::AI::HttpRetry.report_event(
                  label: 'ollama', which_self: self, quiet: opts[:quiet],
                  http_method: http_method, rest_call: rest_call,
                  extra: "retryable attempt=#{retry_count}/#{max_attempts}",
                  error: e
                )
              end
              sleep(PWN::AI::HttpRetry.retry_after_s(retry_count: retry_count) + rand(0.3..2.0))
              retry
            end
            raise e
          end
        rescue RestClient::ExceptionWithResponse => e
          raise e if Thread.current[:pwn_provider_attempt_owner]

          body = begin
            e.response.to_s[0, 800]
          rescue StandardError
            ''
          end
          raise "ERROR: Ollama #{e.message}: #{body}"
        rescue StandardError => e
          case e.message
          when '400 Bad Request', '404 Resource Not Found'
            raise "#{e.message}: #{e.respond_to?(:response) ? e.response : e.message}"
          else
            raise e
          end
        ensure
          PWN::Log::TTYSpinner.stop(spin: spin)
        end

        # Pull a user-visible answer out of a reasoning/"thinking" channel.
        # Prefer text after common end markers; otherwise return the full
        # thinking string so the agent never surfaces a blank final.
        private_class_method def self.visible_from_thinking(opts = {})
          thinking = opts[:thinking].to_s
          return '' if thinking.strip.empty?

          markers = [
            %r{</think>}i,
            %r{</thinking>}i,
            /(?:\A|\n)\s*Final\s*Answer\s*:\s*/i,
            /(?:\A|\n)\s*Answer\s*:\s*/i,
            /Final\s*Answer\s*:\s*/i
          ]
          markers.each do |rx|
            if (m = thinking.match(rx))
              tail = thinking[(m.end(0))..].to_s.strip
              return tail unless tail.empty?
            end
          end
          thinking.strip
        end

        # Replies are UTF-8 on the wire and a character may span several reads,
        # so the assembled buffer is retagged once, for text and tool replies
        # alike: Net::HTTP yields binary chunks, and a binary-tagged tool reply
        # holding any non-ASCII character (an ellipsis, a dash) would otherwise
        # reach StreamPreview and be shown as display-only, discarding every
        # tool call it carried. Only bytes that are not valid UTF-8 stay binary:
        # a text reply fails outright, a tool reply is recovered for display.
        private_class_method def self.retag_stream_body!(opts = {})
          buf = opts[:buf]
          buf.force_encoding(Encoding::UTF_8)
          return buf if buf.valid_encoding?
          raise 'ERROR: Ollama text response contains invalid UTF-8' unless opts[:tool_reply]

          buf.force_encoding(Encoding::BINARY)
        end

        # Merge an Ollama streaming body (NDJSON native /api/chat OR OpenAI-compat
        # SSE on /v1/chat/completions) into a single JSON string matching the
        # non-stream response shape used by #chat / #chat_with_tools.
        private_class_method def self.assemble_ollama_stream(opts = {})
          preview = StreamPreview.new(body: opts[:body].to_s, provider: 'Ollama')
          rest_call = opts[:rest_call].to_s

          records = stream_records(body: preview.body, rest_call: rest_call)
          done = false
          payloads = records.filter_map do |record|
            raise "ERROR: Ollama incomplete SSE stream for #{rest_call}: unterminated event" if record[:incomplete]
            raise "ERROR: Ollama stream error for #{rest_call}" if preview.required? && record[:event] == 'error'

            data = record[:data]
            if data == '[DONE]'
              done = true
              next
            end
            raise "ERROR: Ollama malformed stream after [DONE] for #{rest_call}" if done

            payload = parse_stream_payload(data: data, rest_call: rest_call)
            error = payload[:error] || (payload if record[:event] == 'error')
            if error
              raise "ERROR: Ollama stream error for #{rest_call}" if preview.required?

              detail = error.is_a?(Hash) ? (error[:message] || error) : error
              raise "ERROR: Ollama stream error for #{rest_call}: #{detail}"
            end
            payload
          end
          raise "ERROR: Ollama incomplete stream for #{rest_call}: no payloads" if payloads.empty?

          openai_compat = rest_call.include?('chat/completions') || payloads.any? { |p| p.key?(:choices) }
          if openai_compat
            finished = payloads.any? { |p| Array(p[:choices]).any? { |ch| ch[:finish_reason] } }
            raise "ERROR: Ollama incomplete stream for #{rest_call}: missing terminal event" unless done || finished

            return preview.display!(payloads: payloads, sse: true, done: done) if preview.required?

            assemble_openai_compat_stream(payloads: payloads)
          else
            raise "ERROR: Ollama malformed native stream for #{rest_call}: expected message object" unless payloads.any? { |p| p[:message].is_a?(Hash) } && payloads.all? { |p| !p.key?(:message) || p[:message].is_a?(Hash) }
            raise "ERROR: Ollama incomplete native stream for #{rest_call}: missing terminal done frame" unless payloads.last[:done] == true && payloads[0...-1].all? { |p| p[:done] == false }

            return preview.display!(payloads: payloads, sse: false) if preview.required?

            assemble_native_chat_stream(payloads: payloads)
          end
        end

        # SSE dispatches at blank lines, joining every data field with a newline.
        # Native NDJSON accepts a complete last record without a trailing newline.
        private_class_method def self.stream_records(opts = {})
          lines = opts[:body].sub(/\A\uFEFF/, '').split(/\r\n|\r|\n/, -1)
          lines.pop if lines.last == ''
          sse = lines.any? { |line| line.match?(/\A(?:data|event|id|retry)(?::|\z)|\A:/) }
          return lines.reject { |line| line.strip.empty? }.map { |line| { data: line } } unless sse

          records = []
          data = []
          event = nil
          lines.each do |line|
            if line.empty?
              records << { data: data.join("\n"), event: event } unless data.empty?
              data = []
              event = nil
            else
              field, value = line.split(':', 2)
              value = value.to_s.delete_prefix(' ')
              data << value if field == 'data'
              event = value if field == 'event'
            end
          end
          # Keep framing failures ordered after any earlier provider error event.
          records.reject! { |record| record[:data].empty? }
          records << { incomplete: true } unless data.empty?
          records
        end

        private_class_method def self.parse_stream_payload(opts = {})
          payload = JSON.parse(opts[:data], symbolize_names: true)
          raise "ERROR: Ollama malformed stream for #{opts[:rest_call]}: expected object" unless payload.is_a?(Hash)

          payload
        rescue JSON::ParserError
          raise "ERROR: Ollama malformed stream JSON for #{opts[:rest_call]}"
        end

        # Native Ollama /api/chat NDJSON → single-object JSON string.
        private_class_method def self.assemble_native_chat_stream(opts = {})
          payloads = opts[:payloads]
          final = payloads.last
          content = +''
          thinking = +''
          tool_calls = []
          role = 'assistant'

          payloads.each do |p|
            msg = p[:message] || {}
            role = msg[:role] if msg[:role]
            content << msg[:content].to_s if msg[:content]
            thinking << msg[:thinking].to_s if msg[:thinking]
            Array(msg[:tool_calls]).each do |tc|
              tool_calls << tc unless tool_calls.any? { |existing| existing == tc }
            end
          end

          content = visible_from_thinking(thinking: thinking) if content.empty? && !thinking.empty? && tool_calls.empty?

          message = { role: role, content: content }
          message[:thinking] = thinking unless thinking.empty?
          message[:tool_calls] = tool_calls unless tool_calls.empty?

          merged = {
            model: final[:model],
            created_at: final[:created_at],
            message: message,
            done: final[:done],
            done_reason: final[:done_reason],
            total_duration: final[:total_duration],
            load_duration: final[:load_duration],
            prompt_eval_count: final[:prompt_eval_count],
            prompt_eval_duration: final[:prompt_eval_duration],
            eval_count: final[:eval_count],
            eval_duration: final[:eval_duration]
          }.compact

          merged.to_json
        end

        # OpenAI-compat /v1/chat/completions SSE → single chat.completion JSON.
        private_class_method def self.assemble_openai_compat_stream(opts = {})
          payloads = opts[:payloads]
          base = payloads.first || {}
          content = +''
          role = 'assistant'
          tool_calls_by_idx = {}
          finish_reason = nil
          usage = nil

          payloads.each do |p|
            usage = p[:usage] if p[:usage]
            Array(p[:choices]).each do |ch|
              finish_reason = ch[:finish_reason] if ch[:finish_reason]
              delta = ch[:delta] || ch[:message] || {}
              role = delta[:role] if delta[:role]
              content << delta[:content].to_s if delta[:content]

              Array(delta[:tool_calls]).each do |tc|
                idx = tc[:index] || 0
                slot = tool_calls_by_idx[idx] ||= {
                  id: nil,
                  type: 'function',
                  function: { name: +'', arguments: +'' }
                }
                slot[:id] = tc[:id] if tc[:id]
                slot[:type] = tc[:type] if tc[:type]
                fn = tc[:function] || {}
                slot[:function][:name] << fn[:name].to_s if fn[:name]
                slot[:function][:arguments] << fn[:arguments].to_s if fn[:arguments]
              end
            end
          end

          message = { role: role, content: content }
          unless tool_calls_by_idx.empty?
            message[:tool_calls] = tool_calls_by_idx.keys.sort.map do |idx|
              tool_calls_by_idx[idx]
            end
          end

          merged = {
            id: base[:id],
            object: 'chat.completion',
            created: base[:created],
            model: base[:model],
            choices: [{
              index: 0,
              message: message,
              finish_reason: finish_reason || 'stop'
            }]
          }
          merged[:usage] = usage if usage
          merged.to_json
        end

        # Supported Method Parameters::
        # response = PWN::AI::Providers::Ollama.get_models

        public_class_method def self.get_models
          models = ollama_rest_call(rest_call: 'api/tags')

          JSON.parse(models, symbolize_names: true)[:models]
        rescue StandardError => e
          raise e
        end

        # Supported Method Parameters::
        # model = PWN::AI::Providers::Ollama.get_model(name: 'required - tag name')
        #
        # Local tags have size and family, not token prices. get_model reads
        # /api/show for that tag and returns it. Missing pricing stays missing.

        public_class_method def self.get_model(opts = {})
          name = opts[:name].to_s.strip
          raise 'ERROR: Model name is required' if name.empty?

          hop = PWN::AI::ModelCatalog.lookup_opts(opts)
          row = PWN::AI::ModelCatalog.parse_row(
            raw: ollama_rest_call(hop.merge(http_method: :post, rest_call: 'api/show', http_body: { model: name }))
          )
          return row if PWN::AI::ModelCatalog.model_row?(row: row)
          return nil if opts[:fallback] == false

          listed = PWN::AI::ModelCatalog.parse_row(raw: ollama_rest_call(hop.merge(rest_call: 'api/tags')))
          PWN::AI::ModelCatalog.find_row(models: listed.is_a?(Hash) ? listed[:models] : listed, name: name)
        rescue StandardError => e
          raise e if name.empty?

          nil
        end

        # Coerce OpenAI-wire message history into Ollama-native shapes before
        # POST /api/chat (or Open WebUI /ollama/api/chat):
        # - function.arguments must be a Hash/Array object, not a JSON string
        #   (string args → HTTP 400 "can't find closing '}' symbol")
        # - assistant content nil + tool_calls → "" (Open WebUI form validation)
        # - system/developer rows after the first message are merged into one
        #   leading system message. Qwen-style templates raise HTTP 500
        #   "System message must be at the beginning" otherwise.
        private_class_method def self.parse_tool_arguments_object(opts = {})
          raw = opts[:arguments]
          case raw
          when Hash, Array then raw
          when nil then {}
          when String
            s = raw.strip
            return {} if s.empty?

            begin
              parsed = JSON.parse(s, symbolize_names: true)
              return parsed if parsed.is_a?(Hash) || parsed.is_a?(Array)
            rescue JSON::ParserError
              nil
            end
            { value: s }
          else
            { value: raw.to_s }
          end
        end

        private_class_method def self.normalize_messages_for_ollama(opts = {})
          rows = Array(opts[:messages]).filter_map do |m|
            next unless m.is_a?(Hash)

            role = (m[:role] || m['role']).to_s
            out = { role: role }

            tcs = m[:tool_calls] || m['tool_calls']
            has_tcs = false
            if tcs
              wired = Array(tcs).filter_map do |tc|
                next unless tc.is_a?(Hash)

                fn = tc[:function] || tc['function'] || {}
                name = fn[:name] || fn['name'] || tc[:name] || tc['name']
                args = fn[:arguments] || fn['arguments'] || tc[:arguments] || tc['arguments']
                {
                  id: (tc[:id] || tc['id'] || "call_#{SecureRandom.hex(4)}").to_s,
                  type: (tc[:type] || tc['type'] || 'function').to_s,
                  function: {
                    name: name.to_s,
                    arguments: parse_tool_arguments_object(arguments: args)
                  }
                }
              end
              unless wired.empty?
                out[:tool_calls] = wired
                has_tcs = true
              end
            end

            if m.key?(:content) || m.key?('content')
              content = m.key?(:content) ? m[:content] : m['content']
              out[:content] = case content
                              when nil then has_tcs ? '' : nil
                              when String then content
                              when Hash, Array then JSON.generate(content)
                              else content.to_s
                              end
            elsif has_tcs
              out[:content] = ''
            end

            name = m[:name] || m['name']
            out[:name] = name.to_s if name && !name.to_s.empty?

            tcid = m[:tool_call_id] || m['tool_call_id']
            out[:tool_call_id] = tcid.to_s if tcid && !tcid.to_s.empty?

            out
          end
          lead_system(messages: rows, fold_into_user: opts[:fold_into_user])
        end

        # One system role is only safe when the server does not already prepend one.
        # Models whose template raises "System message must be at the beginning"
        # already carry a Modelfile SYSTEM prompt. Fold client system text into
        # the first user message instead of sending a second system role.
        private_class_method def self.lead_system(opts = {})
          parts = []
          rest = []
          Array(opts[:messages]).each do |row|
            next unless row.is_a?(Hash)

            role = (row[:role] || row['role']).to_s
            if %w[system developer].include?(role)
              text = (row.key?(:content) ? row[:content] : row['content']).to_s
              parts << text unless text.strip.empty?
            else
              rest << row.dup
            end
          end
          return rest if parts.empty?

          text = parts.join("\n\n")
          return [{ role: 'system', content: text }] + rest unless opts[:fold_into_user]

          user = rest.find { |row| (row[:role] || row['role']).to_s == 'user' }
          if user
            body = (user.key?(:content) ? user[:content] : user['content']).to_s
            # Returned history may already contain this strict-template prefix.
            user[:content] = body == text || body.start_with?("#{text}\n\n") ? body : "#{text}\n\n#{body}"
            user.delete('content')
            rest
          else
            [{ role: 'user', content: text }] + rest
          end
        end

        private_class_method def self.strict_system_template?(opts = {})
          name = opts[:model].to_s.strip
          return false if name.empty?

          @strict_system_cache ||= {}
          return @strict_system_cache[name] if @strict_system_cache.key?(name)

          @strict_system_cache[name] = template_rejects_later_system?(model: name)
        rescue StandardError
          false
        end

        private_class_method def self.template_rejects_later_system?(opts = {})
          name = opts[:model].to_s
          names = [name]
          names << "#{name}:latest" unless name.include?(':')
          names.each do |candidate|
            raw = ollama_rest_call(
              http_method: :post, rest_call: 'api/show',
              http_body: { model: candidate }, timeout: 8, quiet: true, non_interactive: true
            )
            template = PWN::AI::ModelCatalog.parse_row(raw: raw)
            text = template.is_a?(Hash) ? (template[:template] || template['template']).to_s : ''
            return true if text.include?('System message must be at the beginning')
          end
          false
        rescue StandardError
          false
        end

        private_class_method def self.thinking_controls(opts = {})
          name = opts[:model].to_s.strip
          return { efforts: [], default: nil } if name.empty?

          names = [name]
          names << "#{name}:latest" unless name.include?(':')
          names.each do |candidate|
            raw = ollama_rest_call(
              http_method: :post, rest_call: 'api/show',
              http_body: { model: candidate }, timeout: 8, quiet: true, non_interactive: true
            )
            parsed = raw.is_a?(Hash) ? raw : JSON.parse(raw.to_s)
            thinking = parsed[:thinking] || parsed['thinking']
            next unless thinking.is_a?(Hash)

            values = Array(thinking[:values] || thinking['values'])
            efforts = values.map(&:to_s).reject { |value| %w[true false].include?(value.downcase) }
            next if efforts.empty?

            default = (thinking[:default] || thinking['default']).to_s
            default = nil unless efforts.include?(default)
            return { efforts: efforts, default: default }
          end
          { efforts: [], default: nil }
        rescue StandardError
          { efforts: [], default: nil }
        end

        private_class_method def self.think_wire(opts = {})
          effort = opts[:reasoning_effort].to_s
          return false if opts[:think] == false || %w[none false].include?(effort)
          return true if effort.empty? || effort == 'true'

          effort
        end

        # Supported Method Parameters::
        # response = PWN::AI::Providers::Ollama.chat_with_tools(
        #   messages: 'required - full OpenAI-format messages array (system/user/assistant/tool)',
        #   tools: 'optional - OpenAI tools array [{type:"function", function:{...}}]',
        #   tool_choice: 'optional - "auto" | "none" | {type:"function", function:{name:..}}',
        #   model: 'optional - overrides PWN::Config::Env[:ai][:providers][:ollama][:model]',
        #   temp: 'optional - temperature (defaults to PWN::Config::Env[:ai][:providers][:ollama][:temp] || 1)',
        #   timeout: 'optional - seconds (default 900)',
        #   spinner: 'optional - display spinner (default false)'
        # )
        #
        # Hits Ollama NATIVE POST /api/chat so options.num_ctx / num_predict /
        # keep_alive take effect. Streaming is ON; ollama_rest_call assembles
        # NDJSON chunks back into a single response.

        public_class_method def self.chat_with_tools(opts = {})
          engine = PWN::AI::HttpRetry.provider_config(engine: :ollama)
          model = opts[:model] ||= engine[:model]
          raise 'ERROR: Model is required.  Call #get_models method for details' if model.nil?

          messages = normalize_messages_for_ollama(
            messages: opts[:messages],
            fold_into_user: strict_system_template?(model: model)
          )
          raise 'ERROR: messages array is required' if messages.nil? || messages.empty?

          temp = opts[:temp].to_f
          temp = engine[:temp].to_f.nonzero? || 1 if temp.zero?

          tools_present = opts[:tools] && !opts[:tools].empty?
          tool_temp     = (engine[:tool_temp] || 0.1).to_f
          num_ctx       = (engine[:num_ctx]   || 32_768).to_i
          num_predict   = (engine[:num_predict] || 4_096).to_i
          keep_alive    = engine[:keep_alive] || '30m'

          http_body = {
            model: model,
            messages: messages,
            stream: true,
            keep_alive: keep_alive,
            options: {
              num_ctx: num_ctx,
              num_predict: num_predict,
              temperature: tools_present ? tool_temp : temp
            }
          }
          if tools_present
            http_body[:tools] = opts[:tools]
            fmt = engine[:format]
            http_body[:format] = fmt unless fmt.nil? || fmt.to_s.empty?
          end
          http_body[:tool_choice] = opts[:tool_choice] if opts[:tool_choice]
          http_body[:think] = think_wire(reasoning_effort: opts[:reasoning_effort], think: opts[:think])
          raise ArgumentError, 'Ollama has no server-side tool workspace. Its tools are client-executed.' if Array(opts[:server_tools]).any?

          response = ollama_rest_call(
            http_method: :post,
            rest_call: 'api/chat',
            http_body: http_body,
            timeout: opts[:timeout],
            spinner: opts[:spinner]
          )
          raise 'ERROR: Ollama chat_with_tools received empty response from ollama_rest_call' if response.nil? || (response.respond_to?(:empty?) && response.empty?)

          json_resp = JSON.parse(response, symbolize_names: true)
          msg = json_resp[:message] || json_resp.dig(:choices, 0, :message)
          if msg.is_a?(Hash)
            content = msg[:content].to_s
            thinking = msg[:thinking].to_s
            tcalls = Array(msg[:tool_calls])
            msg = msg.merge(content: visible_from_thinking(thinking: thinking)) if content.strip.empty? && !thinking.strip.empty? && tcalls.empty?
          end
          json_resp[:choices] = [{ message: msg }] if msg && !json_resp.key?(:choices)
          json_resp[:assistant_message] = msg
          raise "ERROR: Ollama response missing message/choices: #{json_resp.inspect[0, 400]}" if msg.nil?

          json_resp
        rescue StandardError => e
          raise e
        end

        # Supported Method Parameters::
        # response = PWN::AI::Providers::Ollama.chat(
        #   request: 'required - message to Ollama'
        #   model: 'optional - model to use for text generation (defaults to PWN::Config::Env[:ai][:providers][:ollama][:model])',
        #   temp: 'optional - creative response float (defaults to PWN::Config::Env[:ai][:providers][:ollama][:temp])',
        #   system_role_content: 'optional - context to set up the model behavior for conversation (Default: PWN::Config::Env[:ai][:providers][:ollama][:system_role_content])',
        #   response_history: 'optional - pass response back in to have a conversation',
        #   speak_answer: 'optional speak answer using PWN::Comms::Voice.text_to_speech (Default: nil)',
        #   timeout: 'optional timeout in seconds (defaults to 900)',
        #   spinner: 'optional - display spinner (defaults to false)'
        # )

        public_class_method def self.chat(opts = {})
          engine = PWN::AI::HttpRetry.provider_config(engine: :ollama)
          request = opts[:request]
          max_prompt_length = engine[:max_prompt_length] ||= 1_000_000
          request_trunc_idx = ((max_prompt_length - 1) / 3.36).floor
          request = request[0..request_trunc_idx]

          model = opts[:model] ||= engine[:model]
          raise 'ERROR: Model is required.  Call #get_models method for details' if model.nil?

          temp = opts[:temp].to_f ||= engine[:temp].to_f
          temp = 1 if temp.zero?

          # Native Ollama chat. Stock ollama serve and many reverse proxies
          # expose /api/chat, not the OpenAI-compat shim /v1/chat/completions
          # (that path 404s when the shim is disabled or not mounted).
          rest_call = 'api/chat'

          response_history = opts[:response_history]

          system_role_content = opts[:system_role_content] ||= engine[:system_role_content]

          system_role = {
            role: 'system',
            content: system_role_content
          }

          user_role = {
            role: 'user',
            content: request
          }

          response_history ||= { choices: [system_role] }

          num_ctx     = (engine[:num_ctx] || 32_768).to_i
          num_predict = (engine[:num_predict] || 4_096).to_i
          keep_alive  = engine[:keep_alive] || '30m'

          http_body = {
            model: model,
            messages: [system_role],
            stream: true,
            keep_alive: keep_alive,
            options: {
              num_ctx: num_ctx,
              num_predict: num_predict,
              temperature: temp
            }
          }

          Array(response_history[:choices] || response_history['choices']).each_with_index do |message, index|
            next if index.zero? && %w[system developer].include?((message[:role] || message['role']).to_s)

            http_body[:messages].push(message)
          end

          http_body[:messages].push(user_role)
          http_body[:messages] = lead_system(
            messages: http_body[:messages],
            fold_into_user: strict_system_template?(model: model)
          )

          timeout = opts[:timeout]
          spinner = opts[:spinner]

          response = ollama_rest_call(
            http_method: :post,
            rest_call: rest_call,
            http_body: http_body,
            timeout: timeout,
            spinner: spinner
          )

          json_resp = JSON.parse(response, symbolize_names: true)
          assistant_resp = json_resp[:message] || json_resp.dig(:choices, 0, :message)
          raise "ERROR: Ollama chat response missing message/choices: #{json_resp.inspect[0, 400]}" if assistant_resp.nil?

          json_resp[:choices] = http_body[:messages]
          json_resp[:choices].push(assistant_resp)

          speak_answer = true if opts[:speak_answer]

          if speak_answer
            answer = assistant_resp[:content]
            text_path = "/tmp/#{SecureRandom.hex}.pwn_voice"
            File.write(text_path, answer)
            PWN::Comms::Voice.text_to_speech(text_path: text_path)
            File.unlink(text_path)
          end

          json_resp
        rescue StandardError => e
          raise e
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
          # Run get models and return its result
          #{self}.get_models

          # Return one local tag via /api/show. Missing token prices stay missing.
          #{self}.get_model(
            name: 'required - tag name',
            timeout: 'optional - seconds (default 15)',
            fallback: 'optional - false skips /api/tags when /api/show misses'
          )

          # Run chat with tools and return its result
          #{self}.chat_with_tools(
            messages: 'required - full OpenAI-format messages array (system/user/assistant/tool)',
            tools: 'optional - OpenAI tools array [{type:function, function:{...}}]',
            tool_choice: 'optional - auto | none | {type:function, function:{name:..}}',
            model: 'optional - overrides PWN::Config::Env[:ai][:providers][:ollama][:model]',
            temp: 'optional - temperature (defaults to PWN::Config::Env[:ai][:providers][:ollama][:temp] || 1)',
            timeout: 'optional - seconds (default 900)',
            spinner: 'optional - display spinner (default false)',
            think: 'optional - true enables Ollama think (default true; false disables)',
            reasoning_effort: 'optional - think level from /api/show thinking.values',
            server_tools: 'optional - rejected; Ollama has no server-side tool workspace'
          )

          # Run chat and return its result
          #{self}.chat(
            request: 'required - message to Ollama',
            model: 'optional - model to use for text generation (defaults to PWN::Config::Env[:ai][:providers][:ollama][:model])',
            temp: 'optional - creative response float (defaults to PWN::Config::Env[:ai][:providers][:ollama][:temp])',
            system_role_content: 'optional - context to set up the model behavior for conversation (Default: PWN::Config::Env[:ai][:providers][:ollama][:system_role_content])',
            response_history: 'optional - pass response back in to have a conversation',
            speak_answer: 'optional - optional speak answer using PWN::Comms::Voice.text_to_speech (Default: nil)',
            timeout: 'optional - optional timeout in seconds (defaults to 900)',
            spinner: 'optional - display spinner (defaults to false)'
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
