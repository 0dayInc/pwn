# frozen_string_literal: true

require 'base64'
require 'digest'
require 'json'
require 'openssl'
require 'rest-client'
require 'securerandom'
require 'socket'
require 'timeout'
require 'uri'
require 'pwn/ai/providers'

module PWN
  module AI
    module Providers
      # This plugin interacts with Google's Gemini API (Generative Language).
      # It provides methods to list models, generate completions, and chat,
      # plus a native tool-calling adapter (`chat_with_tools`) for PWN::AI::Agent::Loop.
      #
      # API documentation: https://ai.google.dev/api
      # Obtain an API key from https://aistudio.google.com/app/apikey
      module Gemini
        API_BASE = 'https://generativelanguage.googleapis.com/v1beta'
        CATALOG_DETAIL_ROUTE = %r{\Amodels/[A-Za-z0-9][A-Za-z0-9._-]*\z}
        private_constant :CATALOG_DETAIL_ROUTE
        # Google's Gemini OAuth guide demonstrates this single scope for models.list.
        # The v1beta discovery document does not publish method scopes for list or generateContent.
        CATALOG_SCOPE = 'https://www.googleapis.com/auth/generative-language.retriever'
        AUTH_URI = 'https://accounts.google.com/o/oauth2/v2/auth'
        TOKEN_URI = 'https://oauth2.googleapis.com/token'
        ENROLL_TIMEOUT = 120
        TOKEN_TIMEOUT = 15
        class MissingCatalogCredentials < RuntimeError; end
        private_constant :MissingCatalogCredentials

        # Keep the existing RestClient transport, but not its implicit ~/.netrc,
        # process-wide logger, redirects, proxies or credential inspection hooks.
        class CatalogRequest < RestClient::Request
          def initialize(args)
            raise 'Gemini catalog credentials cannot be used with RestClient inspection hooks' unless RestClient.before_execution_procs.empty?

            super(args.merge(max_redirects: 0, proxy: nil, verify_ssl: true))
          end

          def log
            nil
          end

          private

          # Only catalog_read may retry; ::Net::HTTP would replay its original headers.
          def net_http_object(...)
            super.tap { |http| http.max_retries = 0 }
          end

          def parse_url_with_auth!(url)
            @uri = URI.parse(url)
            raise ArgumentError, 'Invalid Gemini catalog endpoint' unless @uri.is_a?(URI::HTTP) && @uri.hostname && !@uri.userinfo
          rescue URI::InvalidURIError
            raise ArgumentError, 'Invalid Gemini catalog endpoint', cause: nil
          end
        end
        private_constant :CatalogRequest

        # Supported Method Parameters::
        # gemini_rest_call(
        #   http_method: 'optional HTTP method (defaults to GET)',
        #   rest_call: 'required rest call to make per the schema',
        #   params: 'optional params passed in the URI or HTTP Headers',
        #   http_body: 'optional HTTP body sent in HTTP methods that support it e.g. POST',
        #   timeout: 'optional timeout in seconds (defaults to 900)',
        #   spinner: 'optional - display spinner (defaults to false)'
        # )

        private_class_method def self.gemini_rest_call(opts = {})
          engine = PWN::AI::HttpRetry.provider_config(engine: :gemini)
          if engine.nil?
            error = opts[:catalog_read] ? MissingCatalogCredentials : RuntimeError
            raise error, 'ERROR: Gemini Hash not found in PWN::Config::Env.  Run `pwn -Y default.yaml`, then `PWN::Config::Env` for usage.'
          end
          return catalog_read(opts.merge(engine: engine)) if opts[:catalog_read]

          unless credential_text?(value: catalog_setting(value: engine[:key]))
            non_interactive = opts[:non_interactive] || PWN::AI::ProviderAuth.options(engine)[:non_interactive]
            raise 'Set ai.gemini.key; cannot prompt for an API key noninteractively' unless PWN::AI::ProviderAuth.interactive?(non_interactive: non_interactive)
          end
          token = engine[:key] ||= PWN::Auth::Prompt.mask_password(prompt: 'Google Gemini API Key')

          http_method = if opts[:http_method].nil?
                          :get
                        else
                          opts[:http_method].to_s.scrub.to_sym
                        end

          base_uri = engine[:base_uri] ||= API_BASE
          rest_call = opts[:rest_call].to_s.scrub
          params = opts[:params]
          headers = {
            content_type: 'application/json; charset=UTF-8',
            'x-goog-api-key': token
          }

          http_body = opts[:http_body]
          http_body ||= {}

          timeout = PWN::AI::HttpRetry.timeout_s(opts)
          max_attempts = PWN::AI::HttpRetry.max_attempts(opts)

          spinner = opts[:spinner] || false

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
              response = rest_client.execute(
                method: http_method,
                url: "#{base_uri}/#{rest_call}",
                headers: headers,
                payload: http_body.to_json,
                verify_ssl: true,
                timeout: timeout
              )
            else
              raise "Unsupported HTTP Method #{http_method} for #{self} Plugin"
            end

            response.body
          rescue RestClient::TooManyRequests => e
            raise e if Thread.current[:pwn_provider_attempt_owner]

            retry_count += 1
            if retry_count >= max_attempts
              unless opts[:quiet]
                PWN::AI::HttpRetry.report_event(
                  label: 'gemini', which_self: self, quiet: opts[:quiet],
                  http_method: http_method, rest_call: rest_call,
                  extra: '429 retries exhausted', error: e
                )
              end
              raise "Gemini API Error: #{e.message}: #{e.response}"
            end
            sleep(PWN::AI::HttpRetry.retry_after_s(response: e.response, retry_count: retry_count) + rand(0.3..5.0))
            retry
          rescue RestClient::Exceptions::Timeout => e
            retry_count += 1
            unless opts[:quiet]
              PWN::AI::HttpRetry.report_event(
                label: 'gemini', which_self: self, quiet: opts[:quiet],
                http_method: http_method, rest_call: rest_call,
                extra: "timeout=#{timeout}s attempt=#{retry_count}/#{max_attempts}", error: e
              )
            end
            retry if retry_count < max_attempts

            raise e if Thread.current[:pwn_provider_attempt_owner]

            raise "Gemini API Error: #{e.class}: #{e.message}"
          rescue RestClient::ExceptionWithResponse => e
            raise e if Thread.current[:pwn_provider_attempt_owner]

            raise "Gemini API Error: #{e.message}: #{e.response}"
          rescue StandardError => e
            case e.message
            when '400 Bad Request', '404 Resource Not Found'
              raise "#{e.message}: #{e.response}"
            else
              raise e
            end
          ensure
            PWN::Log::TTYSpinner.stop(spin: spin)
          end
        end

        # No credential-bearing catalog call can reach the generation or tool POST path.
        private_class_method def self.catalog_read(opts = {})
          path = opts.fetch(:rest_call)
          raise ArgumentError, 'Invalid Gemini catalog route' unless path == 'models' || CATALOG_DETAIL_ROUTE.match?(path)

          engine = opts.fetch(:engine)
          access = opts.fetch(:model_lookup, {})
          attempts = 0
          limit = PWN::AI::HttpRetry.max_attempts(opts)
          begin
            base = catalog_setting(value: engine[:base_uri])
            base = API_BASE if base.nil?
            if access.empty?
              headers = catalog_headers(engine: engine, base_uri: base, non_interactive: opts[:non_interactive])
              access[:base] = headers[:authorization] ? API_BASE : base.to_s.dup
              access[:key_headers] = headers unless headers[:authorization]
            else
              # Neither a retry nor a detail-to-list fallback may prompt or switch credential types.
              headers = access[:key_headers] || catalog_headers(engine: engine, base_uri: base, retry_bearer: true)
            end
            attempts += 1
            CatalogRequest.execute(method: :get, url: "#{access[:base]}/#{path}", headers: headers.merge(accept: :json), timeout: PWN::AI::HttpRetry.timeout_s(opts)).body
          rescue RestClient::TooManyRequests => e
            raise 'Gemini catalog request rate limited (HTTP 429)', cause: nil if attempts >= limit

            delay = PWN::AI::HttpRetry.retry_after_s(response: e.response, retry_count: attempts)
            raise 'Gemini catalog request rate limited (HTTP 429)', cause: nil if delay > 60

            sleep(delay + rand(0.3..5.0))
            retry
          rescue RestClient::Exceptions::Timeout
            retry if attempts < limit

            raise 'Gemini catalog request timed out', cause: nil
          rescue RestClient::ExceptionWithResponse => e
            return if opts[:model_lookup] && e.http_code == 404

            raise "Gemini catalog request refused (HTTP #{e.http_code})", cause: nil
          end
        end

        private_class_method def self.catalog_setting(opts = {})
          value = opts[:value]
          return if value.is_a?(String) && (value.empty? || value.start_with?('optional -', 'required -'))

          value
        end

        # Catalog credentials are deliberately not available to chat or tool execution.
        private_class_method def self.catalog_headers(opts = {})
          engine = opts[:engine]
          oauth = PWN::AI::ProviderAuth.options(engine)
          validate_oauth(oauth: oauth)
          non_interactive = opts[:retry_bearer] || oauth[:non_interactive] || opts[:non_interactive]
          if opts[:retry_bearer] || oauth[:enroll] || oauth[:bearer_token] || oauth[:refresh_token] || oauth[:expires_at]
            raise ArgumentError, 'Gemini OAuth requires the default Generative Language base_uri' unless opts[:base_uri] == API_BASE

            token = catalog_bearer(oauth: oauth, non_interactive: non_interactive, retry_bearer: opts[:retry_bearer])
            headers = { authorization: "Bearer #{token}" }
            headers['x-goog-user-project'] = oauth[:quota_project] if oauth[:quota_project]
            return headers
          end

          token = catalog_setting(value: engine[:key])
          if token.nil?
            raise MissingCatalogCredentials, 'Set ai.gemini.key or configure Gemini OAuth; cannot prompt for an API key noninteractively' unless PWN::AI::ProviderAuth.interactive?(non_interactive: non_interactive)

            token = PWN::Auth::Prompt.mask_password(prompt: 'Google Gemini API Key')
            engine[:key] = token if credential_text?(value: token)
          end
          raise ArgumentError, 'Invalid Gemini API key' unless credential_text?(value: token)

          { 'x-goog-api-key': token }
        end

        private_class_method def self.credential_text?(opts = {})
          value = opts[:value]
          value.is_a?(String) && value.ascii_only? && value.match?(/\A[!-~]{1,8192}\z/)
        end

        private_class_method def self.validate_oauth(opts = {})
          oauth = opts[:oauth]
          allowed = %i[client_id client_secret quota_project bearer_token refresh_token expires_at enroll non_interactive]
          raise ArgumentError, 'Unknown Gemini OAuth option' unless (oauth.keys - allowed).empty?

          oauth.each do |key, value|
            next if value.nil?

            valid = case key
                    when :enroll, :non_interactive then [true, false].include?(value)
                    when :expires_at then (value.is_a?(Integer) || value.is_a?(String)) && value.to_s.match?(/\A\d{1,12}\z/)
                    when :bearer_token then bearer_text?(value: value)
                    when :quota_project then credential_text?(value: value) && value.match?(/\A[A-Za-z0-9][A-Za-z0-9.:-]*\z/)
                    else credential_text?(value: value)
                    end
            raise ArgumentError, "Invalid Gemini OAuth #{key}" unless valid
          end
        end

        private_class_method def self.catalog_bearer(opts = {})
          oauth = opts[:oauth]
          return oauth[:bearer_token] if oauth[:bearer_token] && (!oauth[:expires_at] || oauth[:expires_at].to_i > Time.now.to_i)

          refresh = oauth[:refresh_token]
          raise MissingCatalogCredentials, 'Gemini OAuth bearer is missing or expired; no refresh token or permitted enrollment' unless refresh || (oauth[:enroll] && !opts[:retry_bearer])
          raise MissingCatalogCredentials, 'Gemini OAuth enrollment requires an interactive terminal' unless refresh || PWN::AI::ProviderAuth.interactive?(opts)

          client = desktop_client(oauth: oauth)
          form = if refresh
                   client.merge(grant_type: 'refresh_token', refresh_token: refresh, scope: CATALOG_SCOPE)
                 else
                   desktop_authorization(client: client)
                 end
          tokens = token_exchange(form: form)
          PWN::AI::ProviderAuth.store(engine: :gemini, oauth: oauth, tokens: tokens)
          raise 'Gemini OAuth grant expired before the catalog request' if tokens.fetch(:expires_at) <= Time.now.to_i

          tokens.fetch(:bearer_token)
        end

        private_class_method def self.bearer_text?(opts = {})
          value = opts[:value]
          credential_text?(value: value) && value.match?(%r{\A[A-Za-z0-9._~+/-]+=*\z})
        end

        private_class_method def self.desktop_client(opts = {})
          oauth = opts[:oauth]
          raise ArgumentError, 'Configure your own Google Desktop app client_id and client_secret in ai.gemini.oauth' unless oauth[:client_id] && oauth[:client_secret]

          oauth.slice(:client_id, :client_secret)
        end

        # No browser automation or out-of-band code entry. Only the local callback receives the code.
        private_class_method def self.desktop_authorization(opts = {})
          client = opts.fetch(:client)
          Timeout.timeout(ENROLL_TIMEOUT) do
            $stdout.print("Authorize the Gemini model catalog with Google (scope: #{CATALOG_SCOPE})? [y/N] ")
            $stdout.flush
            raise 'Gemini OAuth enrollment declined' unless %w[y yes].include?($stdin.gets(16)&.strip&.downcase)

            state = SecureRandom.urlsafe_base64(32)
            verifier = SecureRandom.urlsafe_base64(64)
            challenge = Base64.urlsafe_encode64(Digest::SHA256.digest(verifier), padding: false)
            TCPServer.open('127.0.0.1', 0) do |server|
              host = "127.0.0.1:#{server.local_address.ip_port}"
              redirect = "http://#{host}/"
              query = URI.encode_www_form(client_id: client.fetch(:client_id), redirect_uri: redirect, response_type: 'code',
                                          scope: CATALOG_SCOPE, access_type: 'offline', prompt: 'consent', state: state,
                                          code_challenge: challenge, code_challenge_method: 'S256')
              $stdout.puts('Open this URL in a browser on this machine. The browser will return to the local listener:')
              $stdout.puts("#{AUTH_URI}?#{query}")
              $stdout.flush
              code = desktop_callback(server: server, host: host, state: state)
              client.merge(grant_type: 'authorization_code', code: code, redirect_uri: redirect, code_verifier: verifier)
            end
          end
        rescue Timeout::Error
          raise 'Gemini OAuth enrollment timed out', cause: nil
        rescue IOError, SystemCallError
          raise 'Gemini OAuth loopback callback failed', cause: nil
        end

        private_class_method def self.desktop_callback(opts = {})
          socket = opts.fetch(:server).accept
          raw = socket.gets("\r\n\r\n", 16_384)
          params = callback_parameters(raw: raw, host: opts.fetch(:host), state: opts.fetch(:state))
          error = if params.nil?
                    'Invalid Gemini OAuth callback'
                  elsif params.key?('error')
                    'Google denied Gemini OAuth consent'
                  elsif !credential_text?(value: params['code'])
                    'Invalid Gemini OAuth callback code'
                  end
          status = error ? '400 Bad Request' : '200 OK'
          body = 'Return to the requesting terminal. You may close this tab.'
          socket.write("HTTP/1.1 #{status}\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\nContent-Length: #{body.bytesize}\r\n\r\n#{body}")
          raise error if error

          params.fetch('code')
        ensure
          socket&.close
        end

        private_class_method def self.callback_parameters(opts = {})
          raw = opts[:raw]
          return unless raw&.ascii_only? && raw.end_with?("\r\n\r\n")

          lines = raw.delete_suffix("\r\n\r\n").split("\r\n")
          query = lines.shift.to_s[%r{\AGET /\?([^\s#]+) HTTP/1\.[01]\z}, 1]
          return unless query && !query.match?(/%(?![0-9A-Fa-f]{2})/) && lines.all? { |line| line.match?(/\A[\w-]+:[\t -~]*\z/) }
          return unless lines.grep(/\AHost:/i).map { |line| line.split(':', 2).last.strip } == [opts.fetch(:host)]

          pairs = URI.decode_www_form(query, Encoding::BINARY)
          params = pairs.to_h
          state = opts.fetch(:state)
          return unless pairs.length == params.length && params['state']&.bytesize == state.bytesize && OpenSSL.fixed_length_secure_compare(params['state'], state)
          return if params.key?('iss') && params['iss'] != 'https://accounts.google.com'

          params
        end

        private_class_method def self.token_exchange(opts = {})
          form = opts.fetch(:form)
          response = Timeout.timeout(TOKEN_TIMEOUT) do
            CatalogRequest.execute(
              method: :post, url: TOKEN_URI, payload: URI.encode_www_form(form),
              headers: { content_type: 'application/x-www-form-urlencoded', accept: :json },
              verify_ssl: true, timeout: TOKEN_TIMEOUT
            )
          end
          raise 'Invalid Gemini OAuth grant response' unless response.code == 200 && response.body.bytesize <= 65_536

          data = JSON.parse(response.body, allow_duplicate_key: false)
          # Both consent and refresh request exactly CATALOG_SCOPE. RFC 6749 §§5.1, 6:
          # Google's token endpoint may omit scope only when it equals the requested scope.
          valid = data.is_a?(Hash) && !data.key?('error') && data.fetch('scope', CATALOG_SCOPE) == CATALOG_SCOPE &&
                  bearer_text?(value: data['access_token']) && data['token_type'].is_a?(String) && data['token_type'].casecmp?('Bearer') &&
                  data['expires_in'].is_a?(Integer) && data['expires_in'].between?(1, (2**31) - 1)
          raise 'Invalid Gemini OAuth grant response' unless valid

          tokens = { bearer_token: data['access_token'], expires_at: Time.now.to_i + data['expires_in'] }
          if form[:grant_type] == 'authorization_code' || data.key?('refresh_token')
            raise 'Invalid Gemini OAuth grant: missing or malformed refresh token' unless credential_text?(value: data['refresh_token'])

            tokens[:refresh_token] = data['refresh_token']
          end
          tokens
        rescue JSON::ParserError, EncodingError
          raise 'Invalid Gemini OAuth grant response', cause: nil
        rescue RestClient::ExceptionWithResponse => e
          raise "Gemini OAuth token request refused (HTTP #{e.http_code})", cause: nil
        rescue RestClient::Exception, Timeout::Error, IOError, SocketError, SystemCallError, OpenSSL::SSL::SSLError
          raise 'Gemini OAuth token request failed or timed out', cause: nil
        end

        private_class_method def self.catalog_model_rows(opts = {})
          body = opts[:body]
          data = JSON.parse(body, symbolize_names: true) if body.is_a?(String)
          rows = data.is_a?(Hash) ? data[:models] : (data if opts[:allow_array])
          valid = rows.is_a?(Array) && rows.all? do |row|
            row.is_a?(Hash) && row.values_at(:name, :id, :slug, :model).any? { |id| id.is_a?(String) && id.valid_encoding? && !id.strip.empty? }
          end
          raise 'Invalid Gemini model list response', cause: nil unless valid

          rows
        rescue JSON::ParserError, EncodingError
          raise 'Invalid Gemini model list response', cause: nil
        end

        # Supported Method Parameters::
        # models = PWN::AI::Providers::Gemini.get_models(non_interactive: true)

        public_class_method def self.get_models(opts = {})
          body = gemini_rest_call(rest_call: 'models', catalog_read: true, non_interactive: opts[:non_interactive])
          catalog_model_rows(body: body)
        end

        # Supported Method Parameters::
        # model = PWN::AI::Providers::Gemini.get_model(name: 'required - model id or models/<id>')
        #
        # Gemini names models as models/<id> and usually publishes token limits,
        # not USD rates. A pricing object on the record is kept; none is invented.

        public_class_method def self.get_model(opts = {})
          name = opts[:name].to_s
          raise 'ERROR: Model name is required' if name.strip.empty?

          hop = PWN::AI::ModelCatalog.lookup_opts(opts).merge(catalog_read: true, model_lookup: {})
          path = "models/#{name.delete_prefix('models/')}"
          if CATALOG_DETAIL_ROUTE.match?(path)
            row = PWN::AI::ModelCatalog.parse_row(raw: gemini_rest_call(hop.merge(rest_call: path)))
            return row if PWN::AI::ModelCatalog.model_row?(row: row)
          end
          return if opts[:fallback] == false

          listed = gemini_rest_call(hop.merge(rest_call: 'models'))
          return if listed.nil?

          PWN::AI::ModelCatalog.find_row(models: catalog_model_rows(body: listed, allow_array: true), name: name)
        rescue MissingCatalogCredentials
          nil
        end

        # ----------------------------------------------------------------------
        # Native tool-calling adapter for PWN::AI::Agent::Loop.
        #
        # Accepts an OpenAI-shape conversation (messages: + tools:), translates
        # it to Gemini's models/{model}:generateContent wire format
        # (systemInstruction, contents[].role 'user'/'model', parts[].text /
        # functionCall / functionResponse, tools[].functionDeclarations), POSTs,
        # then translates the response back to the canonical OpenAI shape:
        #   { choices: [{ message: { role:, content:, tool_calls:[...] } }],
        #     assistant_message: <same hash> }
        #
        # The returned assistant message ALSO carries :_native_content (the raw
        # parts[] array) so that on the next loop iteration we can round-trip
        # functionCall blocks exactly.
        # ----------------------------------------------------------------------

        # Supported Method Parameters::
        # response = PWN::AI::Providers::Gemini.chat_with_tools(
        #   messages: 'required - OpenAI-format messages array (system/user/assistant/tool)',
        #   tools: 'optional - OpenAI tools array [{type:"function", function:{...}}]',
        #   tool_choice: 'optional - "auto" | "none" | "required" | {type:"function", function:{name:..}}',
        #   model: 'optional - overrides PWN::Config::Env[:ai][:providers][:gemini][:model]',
        #   temp: 'optional - temperature (defaults to PWN::Config::Env[:ai][:providers][:gemini][:temp] || 1)',
        #   max_tokens: 'optional - maxOutputTokens (defaults to 8192)',
        #   timeout: 'optional - seconds (default 900)',
        #   spinner: 'optional - display spinner (default false)'
        # )

        public_class_method def self.chat_with_tools(opts = {})
          engine   = PWN::AI::HttpRetry.provider_config(engine: :gemini)
          messages = opts[:messages]
          raise 'ERROR: messages array is required' if messages.nil? || messages.empty?

          model = opts[:model] ||= engine[:model]
          raise 'ERROR: Model is required.  Call #get_models method for details' if model.nil?

          temp = opts[:temp].to_f
          temp = engine[:temp].to_f.nonzero? || 1 if temp.zero?

          system_str, contents = oa_messages_to_gemini(messages: messages)

          http_body = {
            contents: contents,
            generationConfig: {
              temperature: temp,
              maxOutputTokens: opts[:max_tokens] || 8192
            }
          }
          thinking = gemini_thinking_config(model: model, think: opts[:think], reasoning_effort: opts[:reasoning_effort])
          http_body[:generationConfig][:thinkingConfig] = thinking if thinking
          if system_str && !system_str.empty?
            if defined?(PWN::AI::Agent::PromptCache) &&
               PWN::AI::Agent::PromptCache.enabled?(engine: :gemini)
              inst = PWN::AI::Agent::PromptCache.gemini_system_instruction(text: system_str)
              http_body[:systemInstruction] = inst if inst
            else
              http_body[:systemInstruction] = { parts: [{ text: system_str }] }
            end
          end

          if opts[:tools] && !opts[:tools].empty?
            http_body[:tools] = [{
              functionDeclarations: opts[:tools].map do |t|
                fn = t[:function] || t['function'] || t
                {
                  name: fn[:name] || fn['name'],
                  description: fn[:description] || fn['description'],
                  parameters: fn[:parameters] || fn['parameters'] || { type: 'object', properties: {} }
                }
              end
            }]
            http_body[:toolConfig] = gemini_tool_config(choice: opts[:tool_choice]) if opts[:tool_choice]
          end
          http_body = PWN::AI::ServerTools.attach(engine: :gemini, http_body: http_body, request: opts)

          response = gemini_rest_call(
            http_method: :post,
            rest_call: "models/#{model}:generateContent",
            http_body: http_body,
            timeout: opts[:timeout],
            spinner: opts[:spinner]
          )
          return nil if response.nil?

          json_resp = JSON.parse(response, symbolize_names: true)
          raise "Gemini API Error: #{json_resp[:error]}" if json_resp[:error]

          gemini_resp_to_oa(response: json_resp)
        rescue StandardError => e
          raise e
        end

        # OpenAI messages[] -> [system_string, gemini contents[]]
        private_class_method def self.oa_messages_to_gemini(opts = {})
          messages = opts[:messages] ||= []
          system_parts = []
          out = []
          # tool_call_id -> function name (Gemini's functionResponse links by name, not id)
          tool_name_by_id = {}

          messages.each do |m|
            role = (m[:role] || m['role']).to_s
            case role
            when 'system', 'developer'
              system_parts << (m[:content] || m['content']).to_s
            when 'user'
              out << { role: 'user', parts: [{ text: (m[:content] || m['content']).to_s }] }
            when 'assistant'
              raw = m[:_native_content] || m['_native_content']
              if raw.is_a?(Array) && !raw.empty?
                parts = raw.map do |p|
                  key = p.key?(:functionCall) ? :functionCall : 'functionCall'
                  if p[key]
                    call = p[key]
                    tool_name_by_id[(call[:_id] || call['_id']).to_s] = call[:name] || call['name']
                    p.merge(key => call.except(:_id, '_id'))
                  else
                    p
                  end
                end
                out << { role: 'model', parts: parts }
                next
              end

              parts = []
              txt = (m[:content] || m['content']).to_s
              parts << { text: txt } unless txt.empty?
              Array(m[:tool_calls] || m['tool_calls']).each do |tc|
                fn   = tc[:function] || tc['function'] || {}
                args = fn[:arguments] || fn['arguments']
                args_h = if args.is_a?(Hash)
                           args
                         elsif args.is_a?(String) && !args.strip.empty?
                           begin
                             JSON.parse(args)
                           rescue StandardError
                             { _raw: args }
                           end
                         else
                           {}
                         end
                name = fn[:name] || fn['name']
                tool_name_by_id[(tc[:id] || tc['id']).to_s] = name
                parts << { functionCall: { name: name, args: args_h } }
              end
              parts << { text: '' } if parts.empty?
              out << { role: 'model', parts: parts }
            when 'tool'
              tcid = (m[:tool_call_id] || m['tool_call_id']).to_s
              name = (m[:name] || m['name'] || tool_name_by_id[tcid]).to_s
              content = (m[:content] || m['content']).to_s
              resp = begin
                JSON.parse(content)
              rescue StandardError
                { content: content }
              end
              out << { role: 'user', parts: [{ functionResponse: { name: name, response: resp } }] }
            end
          end

          [system_parts.join("\n\n"), out]
        end

        # Gemini generateContent response -> OpenAI chat/completions shape
        private_class_method def self.gemini_resp_to_oa(opts = {})
          resp = opts[:response] ||= {}
          cand  = Array(resp[:candidates]).first || {}
          parts = Array(cand.dig(:content, :parts))

          text = parts.reject { |p| p[:thought] }.select { |p| p.key?(:text) }.map { |p| p[:text] }.join
          thinking = parts.select { |p| p[:thought] }.map { |p| p[:text] }.join
          tool_calls = parts.select { |p| p.key?(:functionCall) }.map do |p|
            fc = p[:functionCall]
            id = "call_#{SecureRandom.hex(8)}"
            # Stash the synthetic id inside the part for round-trip name lookup
            p[:functionCall] = fc.merge(_id: id)
            {
              id: id,
              type: 'function',
              function: { name: fc[:name], arguments: JSON.generate(fc[:args] || {}) }
            }
          end

          msg = {
            role: 'assistant',
            content: text.empty? && !tool_calls.empty? ? nil : text,
            tool_calls: tool_calls,
            _native_content: parts
          }
          msg[:thinking] = thinking unless thinking.to_s.strip.empty?

          usage = resp[:usageMetadata] || {}
          {
            id: "gemini_#{SecureRandom.hex(6)}",
            object: 'chat.completion',
            model: resp[:modelVersion] || cand[:modelVersion],
            stop_reason: cand[:finishReason],
            usage: {
              prompt_tokens: usage[:promptTokenCount],
              completion_tokens: usage[:candidatesTokenCount],
              total_tokens: usage[:totalTokenCount] ||
                ((usage[:promptTokenCount] || 0) + (usage[:candidatesTokenCount] || 0))
            },
            choices: [{ index: 0, message: msg, finish_reason: cand[:finishReason] }],
            assistant_message: msg
          }
        end

        private_class_method def self.reasoning_efforts(opts = {})
          model = opts[:model].to_s.downcase
          return { efforts: [], default: nil } unless model.match?(/\Agemini-[34]/)
          return { efforts: [], default: nil } if model.match?(/embed|imagen|veo|aqa|tts/)

          if model.include?('flash')
            { efforts: %w[minimal low medium high], default: model.include?('flash-lite') ? 'minimal' : 'medium' }
          else
            { efforts: %w[low medium high], default: 'medium' }
          end
        end

        private_class_method def self.gemini_thinking_config(opts = {})
          return nil if opts[:think] == false && opts[:reasoning_effort].to_s.empty?

          config = {}
          config[:includeThoughts] = true unless opts[:think] == false
          effort = opts[:reasoning_effort].to_s
          known = reasoning_efforts(model: opts[:model])[:efforts]
          config[:thinkingLevel] = effort if known.include?(effort)
          config.empty? ? nil : config
        end

        private_class_method def self.gemini_tool_config(opts = {})
          choice = opts[:choice]
          case choice
          when 'none', :none then { functionCallingConfig: { mode: 'NONE' } }
          when 'required', :required, 'any', :any then { functionCallingConfig: { mode: 'ANY' } }
          when Hash
            fn = choice[:function] || choice['function'] || choice
            { functionCallingConfig: { mode: 'ANY', allowedFunctionNames: [fn[:name] || fn['name']] } }
          else # 'auto', :auto, nil, anything else
            { functionCallingConfig: { mode: 'AUTO' } }
          end
        end

        # Supported Method Parameters::
        # response = PWN::AI::Providers::Gemini.chat(
        #   request: 'required - message to Gemini',
        #   model: 'optional - model to use for text generation (defaults to PWN::Config::Env[:ai][:providers][:gemini][:model])',
        #   temp: 'optional - creative response float (defaults to PWN::Config::Env[:ai][:providers][:gemini][:temp])',
        #   system_role_content: 'optional - context to set up the model behavior for conversation (Default: PWN::Config::Env[:ai][:providers][:gemini][:system_role_content])',
        #   response_history: 'optional - pass response back in to have a conversation',
        #   speak_answer: 'optional speak answer using PWN::Comms::Voice.text_to_speech (Default: nil)',
        #   timeout: 'optional timeout in seconds (defaults to 900)',
        #   spinner: 'optional - display spinner (defaults to false)'
        # )

        public_class_method def self.chat(opts = {})
          engine  = PWN::AI::HttpRetry.provider_config(engine: :gemini)
          request = opts[:request]
          max_prompt_length = engine[:max_prompt_length] ||= 1_000_000
          request = request.to_s[0, ((max_prompt_length - 1) / 3.36).floor]

          model = opts[:model] ||= engine[:model]
          raise 'ERROR: Model is required.  Call #get_models method for details' if model.nil?

          temp = opts[:temp].to_f
          temp = engine[:temp].to_f.nonzero? || 1 if temp.zero?

          system_role_content = opts[:system_role_content] ||= engine[:system_role_content]
          system_role = { role: 'system', content: system_role_content }
          user_role   = { role: 'user',   content: request }

          response_history = opts[:response_history]
          response_history ||= { choices: [system_role] }

          # Build the OpenAI-shape messages array, then reuse the Gemini
          # translator so .chat and .chat_with_tools share one wire path.
          messages = [system_role]
          if response_history[:choices].length > 1
            response_history[:choices][1..].each do |msg|
              r = (msg[:role] || msg['role']).to_s
              next if r == 'system'

              messages.push(msg)
            end
          end
          messages.push(user_role)

          sys_str, contents = oa_messages_to_gemini(messages: messages)

          http_body = {
            contents: contents,
            generationConfig: { temperature: temp, maxOutputTokens: 8192 }
          }
          http_body[:systemInstruction] = { parts: [{ text: sys_str }] } if sys_str && !sys_str.empty?

          response = gemini_rest_call(
            http_method: :post,
            rest_call: "models/#{model}:generateContent",
            http_body: http_body,
            timeout: opts[:timeout],
            spinner: opts[:spinner]
          )

          json_resp = JSON.parse(response, symbolize_names: true)
          raise "Gemini API Error: #{json_resp[:error]}" if json_resp[:error]

          parts = Array(json_resp.dig(:candidates, 0, :content, :parts))
          assistant_content = parts.select { |p| p.key?(:text) }.map { |p| p[:text] }.join
          assistant_resp = { role: 'assistant', content: assistant_content }

          # Build choices for PWN compatibility: [system, ...history..., user, assistant]
          json_resp[:choices] = messages
          json_resp[:choices].push(assistant_resp)
          json_resp[:id] ||= "gemini_#{SecureRandom.hex(6)}"
          json_resp[:object] ||= 'chat.completion'
          json_resp[:model]  ||= model

          usage = json_resp[:usageMetadata] || {}
          json_resp[:usage] = {
            prompt_tokens: usage[:promptTokenCount] || 0,
            completion_tokens: usage[:candidatesTokenCount] || 0,
            total_tokens: usage[:totalTokenCount] ||
                          ((usage[:promptTokenCount] || 0) + (usage[:candidatesTokenCount] || 0))
          }

          if opts[:speak_answer]
            text_path = "/tmp/#{SecureRandom.hex}.pwn_voice"
            File.write(text_path, assistant_content)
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
          #{self}.get_models(
            non_interactive: 'optional - prohibit interactive catalog authorization or API-key prompts'
          )

          # Return one model record. Gemini usually publishes token limits, not USD rates.
          #{self}.get_model(
            name: 'required - model id or models/<id>',
            timeout: 'optional - seconds (default 15)',
            non_interactive: 'optional - prohibit prompting for catalog credentials (default true)',
            fallback: 'optional - false skips the list lookup used for missing details or nonstandard names'
          )

          # Native tool-calling adapter for PWN::AI::Agent::Loop
          #{self}.chat_with_tools(
            assistant_message: 'optional - <same hash> }',
            messages: 'required - OpenAI-format messages array (system/user/assistant/tool)',
            tools: 'optional - OpenAI tools array [{type:function, function:{...}}]',
            tool_choice: 'optional - auto | none | required | {type:function, function:{name:..}}',
            model: 'optional - overrides PWN::Config::Env[:ai][:providers][:gemini][:model]',
            temp: 'optional - temperature (defaults to PWN::Config::Env[:ai][:providers][:gemini][:temp] || 1)',
            max_tokens: 'optional - maxOutputTokens (defaults to 8192)',
            timeout: 'optional - seconds (default 900)',
            spinner: 'optional - display spinner (default false)',
            think: 'optional - true includes Gemini thought parts (default true; false disables)',
            reasoning_effort: 'optional - thinkingLevel when the model supports named levels'
          )

          # Run chat and return its result
          #{self}.chat(
            request: 'required - message to Gemini',
            model: 'optional - model to use for text generation (defaults to PWN::Config::Env[:ai][:providers][:gemini][:model])',
            temp: 'optional - creative response float (defaults to PWN::Config::Env[:ai][:providers][:gemini][:temp])',
            system_role_content: 'optional - context to set up the model behavior for conversation (Default: PWN::Config::Env[:ai][:providers][:gemini][:system_role_content])',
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
