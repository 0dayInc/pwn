# frozen_string_literal: true

require 'json'
require 'base64'
require 'net/http'
require 'openssl'
require 'securerandom'
require 'timeout'
require 'uri'
require 'pwn/ai/providers'

module PWN
  module AI
    module Providers
      # Client for Open WebUI's REST API via PWN::HTTP::TransparentBrowser (:rest).
      #
      # Live Open WebUI routes (gateway base_uri, no trailing slash):
      #   GET  /api/v1/models              OpenAI-compat model list (:data)
      #   POST /api/v1/chat/completions    OpenAI-compat chat (SSE when stream:true)
      #   POST /api/chat/completions       alias of the above
      #   GET  /ollama/api/tags            proxied Ollama tags (:models)
      #   POST /ollama/api/chat            proxied Ollama chat (NDJSON when stream:true)
      #   POST /ollama/api/embed           proxied embeddings (see PWN::AI::Memory::Index)
      #
      # Bare /api/chat and bare /v1/* are NOT API routes on stock Open WebUI —
      # they 405 or return the SPA HTML shell.
      module OpenWebUI
        private_class_method def self.real_config_value?(opts = {})
          s = opts[:value].to_s.strip
          return false if s.empty?
          return false if s.match?(/\A(optional|required)\b/i)
          return false if s.match?(/REDACTED/i)
          return false if s.match?(/\A<{3}.*>{3}\z/)

          true
        end

        SIGN_IN = 'Sign in through the normal Web UI instead.'
        GATEWAY_TIMEOUT = 30
        private_constant :SIGN_IN, :GATEWAY_TIMEOUT

        private_class_method def self.oauth_gateway(opts = {})
          value = opts[:base_uri]
          uri = URI.parse(value) if value.is_a?(String) && value.ascii_only?
          unless uri.is_a?(URI::HTTPS) && uri.hostname&.match?(/\A[a-z0-9.:-]+\z/i) && uri.port.between?(1, 65_535) &&
                 !value.include?('@') && !uri.userinfo && !uri.query && !uri.fragment &&
                 uri.path.match?(%r{\A(?:/[a-zA-Z0-9._~-]+)*/?\z}) && !uri.path.split('/').intersect?(%w[. ..])
            raise URI::InvalidURIError
          end

          uri.normalize.to_s.delete_suffix('/').freeze
        rescue URI::Error
          raise "Open WebUI exchange requires a trusted HTTPS base_uri without credentials, query, fragment or ambiguous path. #{SIGN_IN}", cause: nil
        end

        # One direct TLS request: no proxy, wire logging, redirects, cookies or retries.
        private_class_method def self.gateway_request(opts = {})
          request = opts[:request]
          uri = request.uri
          http = ::Net::HTTP.new(uri.hostname, uri.port, nil)
          http.set_debug_output(nil)
          http.use_ssl = true
          http.verify_mode = OpenSSL::SSL::VERIFY_PEER
          http.verify_hostname = true
          http.max_retries = 0
          timeout = opts[:timeout] || GATEWAY_TIMEOUT
          http.open_timeout = [10, timeout].min
          http.read_timeout = http.write_timeout = timeout
          # ::Net::HTTP reads the full body here; its per-read timer resets as bytes arrive.
          Timeout.timeout(timeout) { http.request(request) }
        rescue StandardError
          raise "Open WebUI HTTPS request failed. #{SIGN_IN}", cause: nil
        end

        private_class_method def self.checked_session_token(opts = {})
          token = opts[:bearer_token]
          expiry = opts[:expires_at]
          raise "Invalid Open WebUI session bearer. #{SIGN_IN}" unless token.is_a?(String) && token.ascii_only? && token.match?(%r{\A[A-Za-z0-9._~+/-]+=*\z})
          raise "Open WebUI session has no valid expiration; non-expiring sessions are not supported by this exchange client. #{SIGN_IN}" unless expiry.is_a?(Integer)
          raise "Open WebUI session expired. #{SIGN_IN}" if expiry <= Time.now.to_i

          token
        end

        private_class_method def self.gateway_json(opts = {})
          response = gateway_request(request: opts[:request], timeout: opts[:timeout])
          operation = opts[:exchange] ? 'token exchange' : 'session request'
          # An optional catalog route that does not exist has no rows to inspect.
          return {} if opts[:optional_catalog] && response.code == '404'

          raise "Open WebUI #{operation} refused (HTTP #{response.code}). #{SIGN_IN}" unless response.code == '200'

          body = response.body
          body = body.dup.force_encoding(Encoding::UTF_8) if body.is_a?(String)
          raise "Invalid Open WebUI #{operation} response. #{SIGN_IN}" unless body.is_a?(String) && body.valid_encoding?

          data = JSON.parse(body, symbolize_names: opts[:symbolize_names] == true, allow_duplicate_key: false, allow_comments: false, allow_invalid_escape: false)
          raise "Invalid Open WebUI #{operation} response. #{SIGN_IN}" unless data.is_a?(Hash)

          status = data.fetch('status') { data[:status] }
          challenge = data.any? { |field, value| value && field.match?(/\A(?:mfa|challenge|requires_mfa|requires_2fa)/i) }
          raise "Open WebUI requires MFA. #{SIGN_IN}" if challenge || status.to_s.match?(/mfa|challenge/i)

          failed = if opts[:exchange]
                     !status.nil? && !%w[ok success authenticated signed_in].include?(status)
                   else # A model record can have its own status, e.g. 'ready'.
                     %w[denied disabled unauthorized unauthenticated].include?(status)
                   end
          raise "Open WebUI #{operation} failed. #{SIGN_IN}" if failed || data['error'] || data[:error] || data['detail'] || data[:detail]

          data
        rescue JSON::ParserError, ArgumentError, EncodingError, TypeError
          # JSON errors can contain credential-bearing response excerpts, including as a cause.
          raise "Invalid Open WebUI #{operation} response. #{SIGN_IN}", cause: nil
        end

        private_class_method def self.exchange_session(opts = {})
          gateway = opts[:gateway]
          oauth = opts.fetch(:oauth)
          provider = oauth[:provider]
          non_interactive = oauth[:non_interactive] || opts[:non_interactive]
          raise "Open WebUI exchange requires an interactive operator terminal. #{SIGN_IN}" unless ProviderAuth.interactive?(non_interactive: non_interactive)
          raise "Set ai.openwebui.oauth.provider to the gateway's configured provider ID. #{SIGN_IN}" unless provider.is_a?(String) && provider.ascii_only? && provider.match?(/\A[a-zA-Z0-9][a-zA-Z0-9._~-]*\z/)

          prompt = "Your authorized #{provider} access token for #{gateway} (only if your administrator enabled exchange and explicitly trusted your client; otherwise cancel)"
          input = begin
            PWN::Auth::Prompt.mask_password(prompt: prompt)
          rescue StandardError
            raise "Open WebUI could not read your own IdP access token. #{SIGN_IN}", cause: nil
          end
          raise "Open WebUI requires your own IdP access token. #{SIGN_IN}" unless input.is_a?(String) && input.ascii_only? && input.match?(/\A[!-~]+\z/)

          uri = URI.parse("#{gateway}/api/v1/auths/oauth/#{provider}/token/exchange")
          request = ::Net::HTTP::Post.new(uri, 'Content-Type' => 'application/json', 'Accept' => 'application/json')
          request.body = JSON.generate(token: input)
          data = gateway_json(request: request, exchange: true)
          raise "Invalid Open WebUI token exchange response. #{SIGN_IN}" unless data['token_type'].is_a?(String) && data['token_type'].casecmp?('Bearer')

          tokens = { bearer_token: data['token'], expires_at: data['expires_at'], gateway_uri: gateway }
          raise "No separate Open WebUI session was issued. #{SIGN_IN}" if checked_session_token(tokens).include?(input)

          ProviderAuth.store(engine: :openwebui, oauth: {}, tokens: tokens)
          tokens
        end

        # Exchange the operator's already-authorized IdP access token, not a device grant.
        public_class_method def self.obtain_oauth_bearer_token(opts = {})
          engine = HttpRetry.provider_config(engine: :openwebui) || {}
          oauth = ProviderAuth.options(engine)
          exchange_session(gateway: oauth_gateway(base_uri: engine[:base_uri]), oauth: oauth, non_interactive: opts[:non_interactive])[:bearer_token]
        end

        # Only the catalog can initiate an exchange; other operations retain their existing key path.
        private_class_method def self.catalog_session(opts = {})
          engine = HttpRetry.provider_config(engine: :openwebui) || {}
          oauth = ProviderAuth.options(engine)
          stored = %i[bearer_token expires_at gateway_uri].any? { |key| !oauth[key].nil? }
          return unless stored || oauth[:enroll] == true

          gateway = oauth_gateway(base_uri: engine[:base_uri])
          return exchange_session(gateway: gateway, oauth: oauth, non_interactive: opts[:non_interactive]) unless stored

          raise "Open WebUI session is not bound to this gateway. #{SIGN_IN}" unless oauth[:gateway_uri] && oauth_gateway(base_uri: oauth[:gateway_uri]) == gateway

          { bearer_token: oauth[:bearer_token], expires_at: oauth[:expires_at], gateway_uri: gateway }
        end

        private_class_method def self.catalog_rows(opts = {})
          path = opts[:path]
          session = opts[:session]
          unless session
            raw = openwebui_rest_call(opts.slice(:non_interactive, :quiet, :timeout, :spinner).merge(rest_call: path))
            return ModelCatalog.parse_row(raw: raw) if opts[:lookup]

            return JSON.parse(raw, symbolize_names: true)
          end

          # Check the deadline again for the fallback GET; never reuse the submitted IdP token.
          token = checked_session_token(session)
          uri = URI.parse("#{session[:gateway_uri]}/#{path}")
          request = ::Net::HTTP::Get.new(uri, 'Authorization' => "Bearer #{token}", 'Accept' => 'application/json')
          gateway_json(request: request, symbolize_names: true, timeout: opts[:timeout], optional_catalog: opts[:optional_catalog])
        end

        private_class_method def self.primary_catalog(opts = {})
          catalog_rows(opts.merge(path: 'api/v1/models', optional_catalog: true))
        end

        # Supported Method Parameters::
        # openwebui_rest_call(
        #   http_method: 'optional HTTP method (defaults to GET)',
        #   rest_call: 'required rest call path relative to base_uri',
        #   params: 'optional params passed in the URI or HTTP Headers',
        #   http_body: 'optional HTTP body sent in HTTP methods that support it e.g. POST',
        #   timeout: 'optional timeout in seconds (defaults to 900)',
        #   spinner: 'optional - display spinner (defaults to false)'
        # )

        private_class_method def self.openwebui_rest_call(opts = {})
          engine = PWN::AI::HttpRetry.provider_config(engine: :openwebui)
          raise 'ERROR: Open WebUI engine hash not found in PWN::Config::Env[:ai][:providers][:openwebui]. Run `pwn -Y default.yaml`, then `PWN::Config::Env` for usage.' if engine.nil?

          base_uri = engine[:base_uri].to_s.strip
          raise 'ERROR: base_uri must be provided in PWN::Config::Env[:ai][:providers][:openwebui][:base_uri]' unless real_config_value?(value: base_uri)

          base_uri = base_uri.chomp('/')

          token = real_config_value?(value: engine[:key]) ? engine[:key].to_s.strip : nil
          if token.nil?
            # JWT/API key is required for Open WebUI. Only solicit on a real TTY;
            # never hang CI / agent tool loops waiting on mask_password.
            non_interactive = opts[:non_interactive] || ProviderAuth.options(engine)[:non_interactive]
            raise 'ERROR: Open WebUI API key missing in PWN::Config::Env[:ai][:providers][:openwebui][:key]. Set it via pwn-vault (Settings >> Account >> JWT Token).' unless ProviderAuth.interactive?(non_interactive: non_interactive)

            token = PWN::Auth::Prompt.mask_password(prompt: 'Open WebUI (i.e. OpenAPI) Key')
            raise 'ERROR: Open WebUI API key is required' if token.to_s.strip.empty?

            engine[:key] = token
          end

          http_method = if opts[:http_method].nil?
                          :get
                        else
                          opts[:http_method].to_s.scrub.to_sym
                        end
          rest_call = opts[:rest_call].to_s.scrub.sub(%r{\A/}, '')
          params = opts[:params]

          headers = {
            content_type: 'application/json; charset=UTF-8',
            authorization: "Bearer #{token}"
          }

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
                # drain the body ourselves. Open WebUI emits NDJSON (proxied
                # /ollama/api/*) or SSE data: lines (OpenAI-compat /api/v1/*).
                # Assemble into a single non-stream JSON body so callers keep
                # JSON.parse + the same :message / :choices shape.
                #
                # IMPORTANT: do NOT RestClient::Response.create(..., request=nil).
                # AbstractResponse#history calls request.redirection_history and
                # raises NoMethodError.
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
                        stream_err = "ERROR: Open WebUI stream absolute timeout after #{timeout}s for #{rest_call} (received #{bytes} bytes - model likely stuck in unbounded thinking; lower num_ctx / set num_predict)"
                        raise stream_err
                      end
                      buf << chunk
                      bytes += chunk.bytesize
                    end
                    code = http_resp.code.to_i
                    unless code.between?(200, 299)
                      stream_err = "ERROR: Open WebUI HTTP #{code} for #{rest_call}: #{buf.to_s[0, 800]}"
                      return
                    end
                    retag_stream_body!(buf: buf, tool_reply: http_body.key?(:tools) || http_body.key?(:tool_ids))
                    if buf.to_s.strip.empty?
                      stream_err = "ERROR: Open WebUI empty stream body for #{rest_call} (HTTP #{code})"
                      return
                    end
                    # SPA HTML mis-route (wrong path → 200 HTML shell)
                    if buf.lstrip.start_with?('<!DOCTYPE', '<!doctype', '<html')
                      stream_err = "ERROR: Open WebUI returned HTML for #{rest_call} (wrong API path or unauthenticated SPA fallback)"
                      return
                    end
                    assembled = assemble_openwebui_stream(body: buf, rest_call: rest_call)
                  end
                )
                raise stream_err if stream_err
                raise "ERROR: Open WebUI stream produced no assembled body for #{rest_call}" if assembled.nil?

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

            # Non-stream path: stock Open WebUI returns the SPA HTML shell
            # (200) for wrong routes like bare /api/chat or /v1/* — reject so
            # callers do not JSON.parse markup into nil choices.
            if response.respond_to?(:to_s)
              body_s = response.to_s
              raise "ERROR: Open WebUI returned HTML for #{rest_call} (wrong API path or unauthenticated SPA fallback)" if body_s.lstrip.start_with?('<!DOCTYPE', '<!doctype', '<html')
            end

            response
          rescue RestClient::TooManyRequests => e
            retry_count += 1
            if retry_count >= max_attempts
              unless opts[:quiet]
                PWN::AI::HttpRetry.report_event(
                  label: 'openwebui', which_self: self, quiet: opts[:quiet],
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
                label: 'openwebui', which_self: self, quiet: opts[:quiet],
                http_method: http_method, rest_call: rest_call,
                extra: "timeout=#{timeout}s attempt=#{retry_count}/#{max_attempts}", error: e
              )
            end
            retry if retry_count < max_attempts

            raise e if Thread.current[:pwn_provider_attempt_owner] || Thread.current[:pwn_session_title]

            nil
          end
        rescue RestClient::ExceptionWithResponse => e
          raise e if Thread.current[:pwn_provider_attempt_owner]

          # Never return nil here — chat_with_tools used to `return nil if response.nil?`
          # which made the agent loop print "[pwn-ai] engine returned no message"
          # with no actionable error. Raise so the caller / REPL surfaces the body.
          body = begin
            e.response.to_s[0, 800]
          rescue StandardError
            ''
          end
          raise "ERROR: Open WebUI #{e.message}: #{body}"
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
        # alike: a binary-tagged tool reply holding any non-ASCII character would
        # otherwise reach StreamPreview as display-only and lose its tool calls.
        # Only bytes that are not valid UTF-8 stay binary: a text reply fails
        # outright, a tool reply is recovered for display.
        private_class_method def self.retag_stream_body!(opts = {})
          buf = opts[:buf]
          buf.force_encoding(Encoding::UTF_8)
          return buf if buf.valid_encoding?
          raise 'ERROR: Open WebUI text response contains invalid UTF-8' unless opts[:tool_reply]

          buf.force_encoding(Encoding::BINARY)
        end

        # Merge an Open WebUI streaming body (NDJSON proxied /ollama/api/chat OR
        # OpenAI-compat SSE on /api/v1/chat/completions) into a single JSON string
        # matching the non-stream response shape used by #chat / #chat_with_tools.
        private_class_method def self.assemble_openwebui_stream(opts = {})
          preview = StreamPreview.new(body: opts[:body].to_s, provider: 'Open WebUI')
          rest_call = opts[:rest_call].to_s

          records = stream_records(body: preview.body, rest_call: rest_call)
          done = false
          payloads = records.filter_map do |record|
            raise "ERROR: Open WebUI incomplete SSE stream for #{rest_call}: unterminated event" if record[:incomplete]
            raise "ERROR: Open WebUI stream error for #{rest_call}" if preview.required? && record[:event] == 'error'

            data = record[:data]
            if data == '[DONE]'
              done = true
              next
            end
            raise "ERROR: Open WebUI malformed stream after [DONE] for #{rest_call}" if done

            payload = parse_stream_payload(data: data, rest_call: rest_call)
            error = payload[:error] || (payload if record[:event] == 'error')
            if error
              raise "ERROR: Open WebUI stream error for #{rest_call}" if preview.required?

              detail = error.is_a?(Hash) ? (error[:message] || error) : error
              raise "ERROR: Open WebUI stream error for #{rest_call}: #{detail}"
            end
            payload
          end
          raise "ERROR: Open WebUI incomplete stream for #{rest_call}: no payloads" if payloads.empty?

          openai_compat = rest_call.include?('chat/completions') || payloads.any? { |p| p.key?(:choices) }
          if openai_compat
            finished = payloads.any? { |p| Array(p[:choices]).any? { |ch| ch[:finish_reason] } }
            raise "ERROR: Open WebUI incomplete stream for #{rest_call}: missing terminal event" unless done || finished

            return preview.display!(payloads: payloads, sse: true, done: done) if preview.required?

            assemble_openai_compat_stream(payloads: payloads)
          else
            raise "ERROR: Open WebUI malformed native stream for #{rest_call}: expected message object" unless payloads.any? { |p| p[:message].is_a?(Hash) } && payloads.all? { |p| !p.key?(:message) || p[:message].is_a?(Hash) }
            raise "ERROR: Open WebUI incomplete native stream for #{rest_call}: missing terminal done frame" unless payloads.last[:done] == true && payloads[0...-1].all? { |p| p[:done] == false }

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
          raise "ERROR: Open WebUI malformed stream for #{opts[:rest_call]}: expected object" unless payload.is_a?(Hash)

          payload
        rescue JSON::ParserError
          raise "ERROR: Open WebUI malformed stream JSON for #{opts[:rest_call]}"
        end

        # Proxied Ollama /ollama/api/chat NDJSON → single-object JSON string.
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
            thinking << msg[:reasoning_content].to_s if msg[:reasoning_content]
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

        # OpenAI-compat /api/v1/chat/completions SSE → single chat.completion JSON.
        private_class_method def self.assemble_openai_compat_stream(opts = {})
          payloads = opts[:payloads]
          base = payloads.first || {}
          content = +''
          thinking = +''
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
              thinking << delta[:reasoning_content].to_s if delta[:reasoning_content]
              thinking << delta[:thinking].to_s if delta[:thinking]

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

          content = visible_from_thinking(thinking: thinking) if content.empty? && !thinking.empty? && tool_calls_by_idx.empty?

          message = { role: role, content: content }
          message[:thinking] = thinking unless thinking.empty?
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
        # response = PWN::AI::Providers::OpenWebUI.get_models

        public_class_method def self.get_models(opts = {})
          # Prefer Open WebUI's own OpenAI-compat catalog; fall back to the
          # proxied Ollama tag list when needed.
          catalog = { session: catalog_session(opts), non_interactive: opts[:non_interactive] }
          parsed = primary_catalog(catalog)
          return parsed[:data] if parsed[:data].is_a?(Array)
          return parsed[:models] if parsed[:models].is_a?(Array)

          models = catalog_rows(catalog.merge(path: 'ollama/api/tags'))[:models]
          raise "Invalid Open WebUI model catalog. #{SIGN_IN}" if catalog[:session] && !models.is_a?(Array)

          models
        end

        # Supported Method Parameters::
        # model = PWN::AI::Providers::OpenWebUI.get_model(name: 'required - model id')
        #
        # Open WebUI mixes OpenAI-compat rows and proxied Ollama tags. A direct
        # model route is tried first; otherwise the already-fetched catalog row
        # is returned. Local tags without a price stay unpriced.

        public_class_method def self.get_model(opts = {})
          name = opts[:name].to_s.strip
          raise 'ERROR: Model name is required' if name.empty?

          hop = ModelCatalog.lookup_opts(opts)
          lookup_catalog_model(hop.merge(session: catalog_session(hop), lookup: true, name: name, fallback: opts[:fallback]))
        end

        private_class_method def self.lookup_catalog_model(opts = {})
          name = opts[:name]
          # A reverse proxy may decode separators and dot segments. Look up unusual IDs in the fixed lists instead.
          safe_id = name.ascii_only? && name.match?(%r{\A[\w.:@+~-]+(?:/[\w.:@+~-]+)*\z}) && !name.split('/').intersect?(%w[. ..])
          if !opts[:session] || safe_id
            row = catalog_rows(opts.merge(path: "api/v1/models/#{URI.encode_www_form_component(name)}", optional_catalog: true))
            return row if ModelCatalog.model_row?(row: row)
          end
          return nil if opts[:fallback] == false

          found = ModelCatalog.find_row(models: primary_catalog(opts), name: name)
          return found if found

          ModelCatalog.find_row(models: catalog_rows(opts.merge(path: 'ollama/api/tags')), name: name)
        rescue StandardError
          raise if opts[:session] # Do not hide an expired/denied session or try a key in its place.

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
        # mini-mythos-mission-ready has a Modelfile SYSTEM prompt and a template that
        # raises if any later message has role system. Fold those rows into the
        # first user message instead of sending a second system role.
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
            raw = openwebui_rest_call(
              http_method: :post, rest_call: 'ollama/api/show',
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
            raw = openwebui_rest_call(
              http_method: :post, rest_call: 'ollama/api/show',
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
        # rows = PWN::AI::Providers::OpenWebUI.workspace_tools(
        #   refresh: 'optional - true ignores a cached workspace tool list',
        #   timeout: 'optional - seconds for the tool list request (default 30)'
        # )
        public_class_method def self.workspace_tools(opts = {})
          refresh = opts[:refresh]
          cached = Thread.current[:pwn_openwebui_workspace_tools]
          return cached if cached && !refresh

          raw = openwebui_rest_call(http_method: :get, rest_call: 'api/v1/tools/', timeout: opts[:timeout] || 30, quiet: true)
          text = raw.is_a?(String) ? raw : raw.to_s
          parsed = text.strip.empty? ? [] : JSON.parse(text)
          rows = parsed.is_a?(Hash) ? (parsed['data'] || parsed[:data] || []) : parsed
          listed = Array(rows).filter_map do |row|
            next unless row.is_a?(Hash)

            id = row['id'] || row[:id]
            name = row['name'] || row[:name]
            next if id.to_s.empty?

            meta = row['meta'] || row[:meta] || {}
            { id: id.to_s, name: name.to_s, description: meta['description'] || meta[:description] || row['description'] || row[:description] }
          end
          Thread.current[:pwn_openwebui_workspace_tools] = listed
          listed
        end

        private_class_method def self.server_tool_ids(opts = {})
          names = Array(opts[:names]).map(&:to_s).reject(&:empty?)
          return [] if names.empty?

          listed = workspace_tools
          names.map do |name|
            row = listed.find { |item| item[:id] == name || item[:name].casecmp?(name) }
            raise ArgumentError, "Open WebUI workspace has no tool #{name}" unless row

            row[:id]
          end
        end

        # Supported Method Parameters::
        # response = PWN::AI::Providers::OpenWebUI.chat_with_tools(
        #   messages: 'required - full OpenAI-format messages array (system/user/assistant/tool)',
        #   tools: 'optional - OpenAI tools array [{type:"function", function:{...}}]',
        #   tool_choice: 'optional - "auto" | "none" | {type:"function", function:{name:..}}',
        #   model: 'optional - overrides PWN::Config::Env[:ai][:providers][:openwebui][:model]',
        #   temp: 'optional - temperature (defaults to PWN::Config::Env[:ai][:providers][:openwebui][:temp] || 1)',
        #   timeout: 'optional - seconds (default 900)',
        #   spinner: 'optional - display spinner (default false)'
        # )
        #
        # Hits Open WebUI's PROXIED Ollama POST /ollama/api/chat so
        # options.num_ctx / num_predict / keep_alive take effect. Streaming is ON;
        # openwebui_rest_call assembles NDJSON chunks back into a single response.
        # Bare POST /api/chat is not an API route on stock Open WebUI (405).

        public_class_method def self.chat_with_tools(opts = {})
          engine = PWN::AI::HttpRetry.provider_config(engine: :openwebui)
          model = opts[:model] ||= engine[:model]
          raise 'ERROR: Model is required.  Call #get_models method for details' unless real_config_value?(value: model)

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
          raise ArgumentError, 'Open WebUI workspace tools do not run on the proxied Ollama chat path. Use chat(server_tools:) or workspace_tool.' if Array(opts[:server_tools]).any?

          response = openwebui_rest_call(
            http_method: :post,
            rest_call: 'ollama/api/chat',
            http_body: http_body,
            timeout: opts[:timeout],
            spinner: opts[:spinner]
          )
          raise 'ERROR: Open WebUI chat_with_tools received empty response from openwebui_rest_call' if response.nil? || (response.respond_to?(:empty?) && response.empty?)

          json_resp = JSON.parse(response, symbolize_names: true)
          msg = json_resp[:message] || json_resp.dig(:choices, 0, :message)
          if msg.is_a?(Hash)
            content = msg[:content].to_s
            thinking = msg[:thinking].to_s
            thinking = msg[:reasoning_content].to_s if thinking.empty?
            tcalls = Array(msg[:tool_calls])
            msg = msg.merge(content: visible_from_thinking(thinking: thinking)) if content.strip.empty? && !thinking.strip.empty? && tcalls.empty?
          end
          json_resp[:choices] = [{ message: msg }] if msg && !json_resp.key?(:choices)
          json_resp[:assistant_message] = msg
          raise "ERROR: Open WebUI response missing message/choices: #{json_resp.inspect[0, 400]}" if msg.nil?

          json_resp
        rescue StandardError => e
          raise e
        end

        # Supported Method Parameters::
        # response = PWN::AI::Providers::OpenWebUI.chat(
        #   request: 'required - message to Open WebUI'
        #   model: 'optional - model to use for text generation (defaults to PWN::Config::Env[:ai][:providers][:openwebui][:model])',
        #   temp: 'optional - creative response float (deafults to PWN::Config::Env[:ai][:providers][:openwebui][:temp])',
        #   system_role_content: 'optional - context to set up the model behavior for conversation (Default: PWN::Config::Env[:ai][:providers][:openwebui][:system_role_content])',
        #   response_history: 'optional - pass response back in to have a conversation',
        #   speak_answer: 'optional speak answer using PWN::Comms::Voice.text_to_speech (Default: nil)',
        #   timeout: 'optional timeout in seconds (defaults to 900)',
        #   spinner: 'optional - display spinner (defaults to false)'
        # )

        public_class_method def self.chat(opts = {})
          engine = PWN::AI::HttpRetry.provider_config(engine: :openwebui)
          request = opts[:request]
          max_prompt_length = engine[:max_prompt_length] ||= 1_000_000
          request_trunc_idx = ((max_prompt_length - 1) / 3.36).floor
          request = request[0..request_trunc_idx]

          model = opts[:model] ||= engine[:model]
          raise 'ERROR: Model is required.  Call #get_models method for details' unless real_config_value?(value: model)

          temp = opts[:temp].to_f ||= engine[:temp].to_f
          temp = 1 if temp.zero?

          # Open WebUI OpenAI-compat path (NOT bare v1/* — that hits the SPA).
          rest_call = 'api/v1/chat/completions'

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

          http_body = {
            model: model,
            messages: [system_role],
            temperature: temp,
            stream: true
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
          server_ids = server_tool_ids(names: opts[:server_tools])
          if server_ids.any?
            http_body[:stream] = false
            http_body[:tool_ids] = server_ids
            http_body[:params] = { function_calling: 'legacy' }
            http_body.delete(:tools)
          end

          timeout = opts[:timeout]
          spinner = opts[:spinner]

          response = openwebui_rest_call(
            http_method: :post,
            rest_call: rest_call,
            http_body: http_body,
            timeout: timeout,
            spinner: spinner
          )

          raw = response.is_a?(String) ? response : response.to_s
          json_resp = JSON.parse(raw, symbolize_names: true)
          assistant_resp = json_resp[:choices].first[:message]
          if assistant_resp.is_a?(Hash)
            content = assistant_resp[:content].to_s
            thinking = assistant_resp[:thinking].to_s
            thinking = assistant_resp[:reasoning_content].to_s if thinking.empty?
            assistant_resp = assistant_resp.merge(content: visible_from_thinking(thinking: thinking)) if content.strip.empty? && !thinking.strip.empty?
          end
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
          # Exchange your own authorized IdP access token at the configured HTTPS gateway; input is masked.
          #{self}.obtain_oauth_bearer_token(
            non_interactive: 'optional - true forbids the exchange even on a terminal'
          )
          # Use only after your gateway administrator has enabled token exchange for your trusted client.
          # Set ai.openwebui.base_uri and ai.openwebui.oauth.provider. No token endpoint override or device grant.
          # Setting ai.openwebui.oauth.non_interactive to true forbids new exchanges, not reads with a bound session.
          # The gateway session is bound to that base URI, must have a future expiration, and cannot refresh automatically.
          # Complete MFA, denied or expired sign-ins in the normal Web UI.

          # List models using an existing key or bound gateway session; set oauth.enroll to true to prompt once when missing.
          #{self}.get_models(
            non_interactive: 'optional - true lists models only with existing credentials, without prompting'
          )

          # Return one catalog row. OpenAI-compat and proxied Ollama tags use different routes.
          #{self}.get_model(
            name: 'required - model id',
            timeout: 'optional - seconds (default 15)',
            non_interactive: 'optional - true by default; false permits a configured enrollment or key prompt on a terminal',
            fallback: 'optional - false skips the catalog list when the direct route misses'
          )

          # List workspace tools installed for this Open WebUI user, including Ask Jev.
          #{self}.workspace_tools(
            refresh: 'optional - true ignores a cached workspace tool list',
            timeout: 'optional - seconds for the tool list request (default 30)'
          )

          # Run chat with tools and return its result
          #{self}.chat_with_tools(
            messages: 'required - full OpenAI-format messages array (system/user/assistant/tool)',
            tools: 'optional - OpenAI tools array [{type:function, function:{...}}]',
            tool_choice: 'optional - auto | none | {type:function, function:{name:..}}',
            model: 'optional - overrides PWN::Config::Env[:ai][:providers][:openwebui][:model]',
            temp: 'optional - temperature (defaults to PWN::Config::Env[:ai][:providers][:openwebui][:temp] || 1)',
            timeout: 'optional - seconds (default 900)',
            spinner: 'optional - display spinner (default false)',
            think: 'optional - true enables backend think (default true; false disables)',
            reasoning_effort: 'optional - think level when the proxied model publishes named levels',
            server_tools: 'optional - rejected here; workspace tools use chat(server_tools:) or workspace_tool'
          )

          # Run chat and return its result
          #{self}.chat(
            request: 'required - message to Open WebUI',
            model: 'optional - model to use for text generation (defaults to PWN::Config::Env[:ai][:providers][:openwebui][:model])',
            temp: 'optional - creative response float (deafults to PWN::Config::Env[:ai][:providers][:openwebui][:temp])',
            system_role_content: 'optional - context to set up the model behavior for conversation (Default: PWN::Config::Env[:ai][:providers][:openwebui][:system_role_content])',
            response_history: 'optional - pass response back in to have a conversation',
            speak_answer: 'optional - optional speak answer using PWN::Comms::Voice.text_to_speech (Default: nil)',
            timeout: 'optional - optional timeout in seconds (defaults to 900)',
            spinner: 'optional - display spinner (defaults to false)',
            server_tools: 'optional - workspace tool names or ids, such as Ask Jev; the server executes them and this request omits client tools'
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
