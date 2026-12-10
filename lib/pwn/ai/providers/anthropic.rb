# frozen_string_literal: true

require 'ipaddr'
require 'json'
require 'logger'
require 'rest-client'
require 'securerandom'
require 'uri'
require 'pwn/ai/providers'

module PWN
  module AI
    module Providers
      # This plugin interacts with Anthropic's Claude API.
      # It provides methods to list models, generate completions, and chat.
      # Authentication: https://platform.claude.com/docs/en/manage-claude/authentication
      # Local CLI token issuance: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/scripting
      module Anthropic
        # Internal helper: true when +opts[:value]+ is a *real* configured value coming
        # from PWN::Config::Mgmt / pwn-vault (i.e. not nil, not blank, and not one of
        # the "optional - ..." / "required - ..." placeholder strings that
        # PWN::Config::Mgmt.default_env writes into a fresh ~/.pwn/pwn.yaml).
        private_class_method def self.real_config_value?(opts = {})
          value = opts[:value]
          return !value.nil? unless value.is_a?(String) # Malformed values are not placeholders.

          s = value.b.strip
          return false if s.empty?
          return false if s.match?(/\A(optional|required)\b/i)

          true
        end

        AUTH_GUIDANCE = 'Claude Pro/Max subscription enrollment is not supported. Do not use Linked billing grants with this client. ' \
                        'For local development, run `ant auth login` separately for a Claude Console workspace. ' \
                        'Securely route the short-lived output of `ant auth print-credentials --access-token` into ' \
                        'ai.anthropic.oauth.platform_access_token in your encrypted configuration; replace it when it expires. ' \
                        'Workloads can supply a Claude API access token issued through Workload Identity Federation in the same field. ' \
                        'Alternatively, set ai.anthropic.key to a Console API key.'
        PLATFORM_API = 'https://api.anthropic.com/v1'
        NO_WIRE_LOG = Logger.new(nil)
        private_constant :AUTH_GUIDANCE, :PLATFORM_API, :NO_WIRE_LOG

        # The former subscription enrollment and refresh entry points only provide
        # migration guidance. PWN never opens a login flow or handles a refresh grant.
        public_class_method def self.obtain_oauth_bearer_token(opts = {})
          raise "Remove the old OAuth client settings. #{AUTH_GUIDANCE}" if opts.is_a?(Hash) && opts.key?(:client_id)

          raise AUTH_GUIDANCE
        end

        public_class_method def self.refresh_oauth_bearer_token(opts = {})
          raise "Remove the saved subscription refresh token. #{AUTH_GUIDANCE}" if opts.is_a?(Hash) && opts.key?(:refresh_token)

          raise AUTH_GUIDANCE
        end

        # Claude API and consumer access tokens can share a prefix. Do not infer
        # provenance from it or automatically migrate tokens from the retired fields.
        private_class_method def self.retired_grant?(opts = {})
          token = opts.fetch(:token)
          oauth = opts.fetch(:oauth)
          token.start_with?('sk-ant-ort') || token == oauth[:bearer_token] || token == oauth[:refresh_token]
        end

        # Credentials are explicit configuration. Never open a browser, run a CLI,
        # read its credential store, or attempt a refresh on the operator's behalf.
        private_class_method def self.auth_headers(opts = {})
          engine = opts.fetch(:engine)
          oauth = PWN::AI::ProviderAuth.options(engine)
          bearer = oauth[:platform_access_token]
          if real_config_value?(value: bearer)
            valid = bearer.is_a?(String) && bearer.ascii_only? && bearer.match?(%r{\A[A-Za-z0-9._~+/-]+=*\z})
            raise ArgumentError, 'ai.anthropic.oauth.platform_access_token must be a single raw Claude API access token.' unless valid
            raise AUTH_GUIDANCE if retired_grant?(token: bearer, oauth: oauth)

            return { authorization: "Bearer #{bearer}" }
          end
          raise AUTH_GUIDANCE if oauth[:enroll] == true

          key = engine[:key]
          unless real_config_value?(value: key)
            unsupported = oauth.except(:platform_access_token, :enroll, :non_interactive).values.any? { |value| real_config_value?(value: value) }
            raise AUTH_GUIDANCE if unsupported
            return nil unless PWN::AI::ProviderAuth.interactive?(non_interactive: opts[:non_interactive] || oauth[:non_interactive])

            key = PWN::Auth::Prompt.mask_password(prompt: 'Anthropic Console API key')
          end
          return nil unless real_config_value?(value: key)
          raise ArgumentError, 'ai.anthropic.key must be a single API key.' unless key.is_a?(String) && key.ascii_only? && key.match?(/\A[!-~]+\z/)
          raise AUTH_GUIDANCE if key.start_with?('sk-ant-oat') || retired_grant?(token: key, oauth: oauth)

          { 'x-api-key' => key }
        end

        # Private HTTPS gateways are supported. Plain HTTP is only for a local
        # service; check the host literal without resolving configured names.
        private_class_method def self.console_key_endpoint?(opts = {})
          value = opts[:value]
          return false unless value.is_a?(String) && value.ascii_only? && value.match?(/\A[!-~]+\z/)

          uri = URI.parse(value)
          return false unless uri.is_a?(URI::HTTP) && !uri.host.to_s.empty? && uri.userinfo.nil? && uri.fragment.nil?

          uri.is_a?(URI::HTTPS) || uri.hostname.casecmp?('localhost') || IPAddr.new(uri.hostname).loopback?
        rescue URI::Error, IPAddr::InvalidAddressError
          false
        end

        private_class_method def self.anthropic_rest_call(opts = {})
          engine = PWN::AI::HttpRetry.provider_config(engine: :anthropic)
          raise 'ERROR: Anthropic Hash not found in PWN::Config::Env.  Run `pwn -Y default.yaml`, then `PWN::Config::Env` for usage.' if engine.nil?

          headers = auth_headers(opts.merge(engine: engine))
          return nil unless headers

          http_method = if opts[:http_method].nil?
                          :get
                        else
                          opts[:http_method].to_s.scrub.to_sym
                        end

          base_uri = real_config_value?(value: engine[:base_uri]) ? engine[:base_uri] : PLATFORM_API
          if headers.key?(:authorization)
            official = base_uri.is_a?(String) && base_uri.ascii_only? && base_uri.match?(%r{\Ahttps://api\.anthropic\.com(?::443)?/v1/?\z}i)
            raise ArgumentError, "Claude Platform access tokens may be sent only to #{PLATFORM_API}. Check ai.anthropic.base_uri." unless official

            base_uri = PLATFORM_API
          elsif !console_key_endpoint?(value: base_uri)
            raise ArgumentError, 'Anthropic Console API keys require an HTTPS endpoint or HTTP loopback, without embedded credentials or a fragment. Check ai.anthropic.base_uri.'
          end
          rest_call = opts[:rest_call].to_s.scrub
          headers.merge!(content_type: 'application/json; charset=UTF-8', 'anthropic-version': '2023-06-01')
          timeout = PWN::AI::HttpRetry.timeout_s(opts)
          max_attempts = PWN::AI::HttpRetry.max_attempts(opts)
          # RestClient otherwise copies authentication headers onto redirects and
          # includes them verbatim when its global request logger is enabled.
          request = {
            method: http_method, url: "#{base_uri}/#{rest_call}", headers: headers,
            # Explicit nils prevent netrc from adding Basic auth alongside x-api-key.
            user: nil, password: nil, verify_ssl: true, timeout: timeout, max_redirects: 0, log: NO_WIRE_LOG
          }
          # The only allowed plaintext hop is loopback itself, not a remote HTTP proxy.
          request[:proxy] = nil if base_uri.match?(%r{\Ahttp://}i)
          browser_obj = PWN::HTTP::TransparentBrowser.open(browser_type: :rest)
          rest_client = browser_obj[:browser]::Request
          spin = PWN::Log::TTYSpinner.start if opts[:spinner]

          retry_count = 0
          begin
            case http_method
            when :delete, :get
              headers[:params] = opts[:params]
            when :post
              http_body = opts[:http_body] || {}
              if http_body.key?(:multipart)
                headers[:content_type] = 'multipart/form-data'
                request[:payload] = http_body
              else
                request[:payload] = http_body.to_json
              end
            else
              raise "Unsupported HTTP Method #{http_method} for #{self} Plugin"
            end
            rest_client.execute(request).body
          rescue RestClient::TooManyRequests => e
            raise e if Thread.current[:pwn_provider_attempt_owner]

            retry_count += 1
            if retry_count >= max_attempts
              unless opts[:quiet]
                PWN::AI::HttpRetry.report_event(
                  label: 'anthropic', which_self: self, quiet: opts[:quiet],
                  http_method: http_method, rest_call: rest_call,
                  extra: '429 retries exhausted', error: e
                )
              end
              raise 'Anthropic API Error: HTTP 429 (rate limit exceeded).', cause: nil
            end
            sleep(PWN::AI::HttpRetry.retry_after_s(response: e.response, retry_count: retry_count) + rand(0.3..5.0))
            retry
          rescue RestClient::Exceptions::Timeout => e
            retry_count += 1
            unless opts[:quiet]
              PWN::AI::HttpRetry.report_event(
                label: 'anthropic', which_self: self, quiet: opts[:quiet],
                http_method: http_method, rest_call: rest_call,
                extra: "timeout=#{timeout}s attempt=#{retry_count}/#{max_attempts}", error: e
              )
            end
            retry if retry_count < max_attempts

            raise e if Thread.current[:pwn_provider_attempt_owner]

            raise "Anthropic API Error: #{e.class}: #{e.message}"
          rescue RestClient::ExceptionWithResponse => e
            status = e.http_code
            if [401, 403].include?(status)
              remedy = if headers.key?(:authorization)
                         'Verify workspace permissions and securely replace ai.anthropic.oauth.platform_access_token ' \
                           'with a fresh Claude API access token (for local sign-in: `ant auth print-credentials --access-token`).'
                       else
                         'Check ai.anthropic.key and its workspace permissions.'
                       end
              # The body is the only explanation a denial carries: the whole
              # redacted body goes to the RN log; a 403 adds its one-line
              # summary and decision class for the operator (a 401 is about the
              # credential itself, so its body stays out of the message). The
              # cause stays detached so request headers never ride the exception.
              PWN::AI::HttpRetry.report_event(
                label: 'anthropic', which_self: self, quiet: true,
                http_method: http_method, rest_call: rest_call, extra: 'denied', error: e
              )
              kind = PWN::AI::HttpRetry.denial_kind(error: e)
              said = status == 403 ? PWN::AI::HttpRetry.response_message(error: e) : ''
              said = said.empty? ? '' : " Provider said: #{said}"
              raise "Anthropic API Error: HTTP #{status} (#{kind}). #{remedy}#{said}", cause: nil
            end
            raise e if Thread.current[:pwn_provider_attempt_owner]

            raise "Anthropic API Error: HTTP #{status}.", cause: nil
          ensure
            PWN::Log::TTYSpinner.stop(spin: spin)
          end
        end

        # Supported Method Parameters::
        # models = PWN::AI::Providers::Anthropic.get_models(non_interactive: true)

        public_class_method def self.get_models(opts = {})
          models = anthropic_rest_call(rest_call: 'models', non_interactive: opts[:non_interactive], timeout: opts[:timeout], quiet: opts[:quiet])
          raise "No Claude API credentials configured. #{AUTH_GUIDANCE}" if models.nil?

          JSON.parse(models, symbolize_names: true)[:data]
        rescue JSON::ParserError
          raise 'Claude Models API returned invalid JSON.', cause: nil
        end

        # Supported Method Parameters::
        # model = PWN::AI::Providers::Anthropic.get_model(name: 'required - model id')
        #
        # The Models API lists id and capabilities. Pricing, when Anthropic
        # includes it on that record, is passed through unchanged. A missing
        # price field is not filled from a public price table.

        public_class_method def self.get_model(opts = {})
          name = opts[:name].to_s.strip
          raise 'ERROR: Model name is required' if name.empty?

          hop = PWN::AI::ModelCatalog.lookup_opts(opts)
          row = PWN::AI::ModelCatalog.parse_row(raw: anthropic_rest_call(hop.merge(rest_call: "models/#{URI.encode_www_form_component(name)}")))
          return row if PWN::AI::ModelCatalog.model_row?(row: row)
          return nil if opts[:fallback] == false

          listed = PWN::AI::ModelCatalog.parse_row(raw: anthropic_rest_call(hop.merge(rest_call: 'models')))
          PWN::AI::ModelCatalog.find_row(models: listed.is_a?(Hash) ? listed[:data] : listed, name: name)
        rescue StandardError => e
          raise e if name.empty?

          nil
        end

        # ----------------------------------------------------------------------
        # Native tool-calling adapter for PWN::AI::Agent::Loop.
        #
        # Accepts an OpenAI-shape conversation (messages: + tools:), translates
        # it to Anthropic's /v1/messages wire format (top-level system string,
        # tool_use / tool_result content blocks, input_schema), POSTs, then
        # translates the response back to the canonical OpenAI shape:
        #   { choices: [{ message: { role:, content:, tool_calls:[...] } }],
        #     assistant_message: <same hash> }
        #
        # The returned assistant message ALSO carries :_native_content (the raw
        # content-block array) so that on the next loop iteration we can
        # round-trip tool_use blocks exactly, which Anthropic requires for a
        # tool_result to be accepted.
        # ----------------------------------------------------------------------

        # Supported Method Parameters::
        # response = PWN::AI::Providers::Anthropic.chat_with_tools(
        #   messages: 'required - OpenAI-format messages array (system/user/assistant/tool)',
        #   tools: 'optional - OpenAI tools array [{type:"function", function:{...}}]',
        #   tool_choice: 'optional - "auto" | "none" | "required" | {type:"function", function:{name:..}}',
        #   model: 'optional - overrides PWN::Config::Env[:ai][:providers][:anthropic][:model]',
        #   temp: 'optional - temperature (defaults to PWN::Config::Env[:ai][:providers][:anthropic][:temp] || 1)',
        #   max_tokens: 'optional - defaults to PWN::Config::Env[:ai][:providers][:anthropic][:max_tokens] || 128_000',
        #   reasoning_effort: 'optional - output_config.effort when the model supports it',
        #   timeout: 'optional - seconds (default 900)',
        #   spinner: 'optional - display spinner (default false)'
        # )

        public_class_method def self.chat_with_tools(opts = {})
          engine   = PWN::AI::HttpRetry.provider_config(engine: :anthropic)
          messages = opts[:messages]
          raise 'ERROR: messages array is required' if messages.nil? || messages.empty?

          model = opts[:model] ||= engine[:model]
          raise 'ERROR: Model is required.  Call #get_models method for details' if model.nil?

          temp = opts[:temp].to_f
          temp = engine[:temp].to_f.nonzero? || 1 if temp.zero?

          system_str, anth_messages = oa_messages_to_anthropic(messages: messages)

          http_body = {
            model: model,
            max_tokens: opts[:max_tokens] || engine[:max_tokens] || 128_000,
            temperature: temp,
            messages: anth_messages
          }
          if system_str && !system_str.empty?
            # Cache breakpoint on the static system prefix + SKILLS
            # index. Dynamic MEMORY/LEARNING stay in a second uncached block.
            if defined?(PWN::AI::Agent::PromptCache) &&
               PWN::AI::Agent::PromptCache.enabled?(engine: :anthropic)
              blocks = PWN::AI::Agent::PromptCache.anthropic_system_blocks(text: system_str)
              http_body[:system] = blocks unless blocks.empty?
            else
              http_body[:system] = system_str
            end
          end

          if opts[:tools] && !opts[:tools].empty?
            http_body[:tools] = opts[:tools].map do |t|
              fn = t[:function] || t['function'] || t
              {
                name: fn[:name] || fn['name'],
                description: fn[:description] || fn['description'],
                input_schema: anthropic_input_schema(schema: fn[:parameters] || fn['parameters'])
              }
            end
            http_body[:tool_choice] = anth_tool_choice(choice: opts[:tool_choice], model: model) if opts[:tool_choice]
          end
          http_body = PWN::AI::ServerTools.attach(engine: :anthropic, http_body: http_body, request: opts)
          effort = opts[:reasoning_effort].to_s
          if !effort.empty? && effort != 'none' && reasoning_efforts(model: model)[:efforts].include?(effort)
            http_body[:output_config] = { effort: effort }
            http_body[:thinking] = { type: 'adaptive' } unless opts[:think] == false
          end

          response = anthropic_rest_call(
            http_method: :post,
            rest_call: 'messages',
            http_body: http_body,
            timeout: opts[:timeout],
            spinner: opts[:spinner]
          )
          return nil if response.nil?

          json_resp = JSON.parse(response, symbolize_names: true)
          raise "Anthropic API Error: #{json_resp[:error] || json_resp}" if json_resp[:error] || json_resp[:type] == 'error'

          anthropic_resp_to_oa(response: json_resp)
        rescue StandardError => e
          raise e
        end

        # Anthropic rejects oneOf, allOf, and anyOf at the root of input_schema.
        # Return a deep copy with those root keys removed and branch properties merged.
        # Nested combinators and the caller's schema stay unchanged.
        private_class_method def self.anthropic_input_schema(opts = {})
          schema = opts[:schema]
          return { type: 'object', properties: {} } unless schema.is_a?(Hash)

          copy = json_copy(value: schema)
          notes = []
          %w[anyOf oneOf allOf].each do |name|
            key = anthropic_schema_key(schema: copy, name: name)
            next unless key

            Array(copy.delete(key)).each do |branch|
              next unless branch.is_a?(Hash)

              anthropic_schema_notes(branch: branch, notes: notes)
              props = branch[:properties] || branch['properties']
              next unless props.is_a?(Hash)

              dest = copy.key?('properties') ? 'properties' : :properties
              copy[dest] = {} unless copy[dest].is_a?(Hash)
              props.each { |prop, spec| copy[dest][prop] = spec unless copy[dest].key?(prop) }
            end
          end
          copy[:type] = 'object' unless copy.key?(:type) || copy.key?('type')
          copy[:properties] = {} unless copy.key?(:properties) || copy.key?('properties')
          unless notes.empty?
            note = "One of these field sets is required: #{notes.uniq.join('; ')}."
            copy[:description] = [copy[:description] || copy['description'], note].compact.reject { |part| part.to_s.empty? }.join(' ')
            copy.delete('description')
          end
          copy
        end

        private_class_method def self.anthropic_schema_notes(opts = {})
          branch = opts[:branch]
          notes = opts[:notes]
          return notes unless branch.is_a?(Hash) && notes.is_a?(Array)

          required = branch[:required] || branch['required']
          notes << required.join('+') if required.is_a?(Array) && required.any?
          %w[anyOf oneOf allOf].each do |name|
            key = anthropic_schema_key(schema: branch, name: name)
            next unless key

            Array(branch[key]).each { |child| anthropic_schema_notes(branch: child, notes: notes) }
          end
          notes
        end

        private_class_method def self.anthropic_schema_key(opts = {})
          schema = opts[:schema]
          name = opts[:name]
          return name if schema.is_a?(Hash) && schema.key?(name)
          return name.to_sym if schema.is_a?(Hash) && schema.key?(name.to_sym)

          nil
        end

        private_class_method def self.json_copy(opts = {})
          value = opts[:value]
          depth = opts.fetch(:depth, 0)
          raise JSON::NestingError, 'tool schema exceeds JSON nesting limit (100)' if depth >= 100 && (value.is_a?(Hash) || value.is_a?(Array))

          case value
          when Hash
            value.each_with_object({}) { |(key, item), out| out[key] = json_copy(value: item, depth: depth + 1) }
          when Array
            value.map { |item| json_copy(value: item, depth: depth + 1) }
          else
            value.is_a?(String) ? value.dup : value
          end
        end

        # OpenAI messages[] -> [system_string, anthropic messages[]]
        private_class_method def self.oa_messages_to_anthropic(opts = {})
          messages = opts[:messages] ||= []
          system_parts = []
          out = []
          pending_tool_results = []

          flush_tool_results = lambda do
            return if pending_tool_results.empty?

            out << { role: 'user', content: pending_tool_results.dup }
            pending_tool_results.clear
          end

          messages.each do |m|
            role = (m[:role] || m['role']).to_s
            case role
            when 'system', 'developer'
              system_parts << (m[:content] || m['content']).to_s
            when 'user'
              flush_tool_results.call
              out << { role: 'user', content: (m[:content] || m['content']).to_s }
            when 'assistant'
              flush_tool_results.call
              # Prefer the raw content-block array if a prior chat_with_tools round
              # attached it — guarantees byte-exact tool_use round-trip.
              raw = m[:_native_content] || m['_native_content']
              if raw.is_a?(Array) && !raw.empty?
                out << { role: 'assistant', content: raw }
                next
              end

              blocks = []
              txt = (m[:content] || m['content']).to_s
              blocks << { type: 'text', text: txt } unless txt.empty?
              Array(m[:tool_calls] || m['tool_calls']).each do |tc|
                fn   = tc[:function] || tc['function'] || {}
                args = fn[:arguments] || fn['arguments']
                input = if args.is_a?(Hash)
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
                blocks << {
                  type: 'tool_use',
                  id: tc[:id] || tc['id'] || "toolu_#{SecureRandom.hex(8)}",
                  name: fn[:name] || fn['name'],
                  input: input
                }
              end
              blocks << { type: 'text', text: '' } if blocks.empty?
              out << { role: 'assistant', content: blocks }
            when 'tool'
              pending_tool_results << {
                type: 'tool_result',
                tool_use_id: (m[:tool_call_id] || m['tool_call_id']).to_s,
                content: (m[:content] || m['content']).to_s
              }
            end
          end
          flush_tool_results.call

          [system_parts.join("\n\n"), out]
        end

        # Anthropic /v1/messages response -> OpenAI chat/completions shape
        private_class_method def self.anthropic_resp_to_oa(opts = {})
          resp = opts[:response] ||= {}
          blocks = Array(resp[:content])
          # When Anthropic hits max_tokens mid tool_use emission it returns the
          # block with input:{} and stop_reason:"max_tokens". Dispatching that
          # yields "ArgumentError: <param> is required" from every tool handler,
          # and round-tripping it in _native_content without a matching
          # tool_result 400s the next turn. Strip those artifacts here.
          if resp[:stop_reason] == 'max_tokens'
            truncated, blocks = blocks.partition do |b|
              b[:type] == 'tool_use' && (b[:input].nil? || (b[:input].respond_to?(:empty?) && b[:input].empty?))
            end
            unless truncated.empty?
              names = truncated.map { |b| b[:name] }.join(', ')
              warn "[pwn-ai] Anthropic hit max_tokens mid tool_use (#{names}); " \
                   'dropping partial call. Raise ai.anthropic.max_tokens in PWN::Config::Env.'
            end
          end
          text       = blocks.select { |b| b[:type] == 'text' }.map { |b| b[:text] }.join
          tool_calls = blocks.select { |b| b[:type] == 'tool_use' }.map do |b|
            {
              id: b[:id],
              type: 'function',
              function: { name: b[:name], arguments: JSON.generate(b[:input] || {}) }
            }
          end

          msg = {
            role: 'assistant',
            content: text.empty? && !tool_calls.empty? ? nil : text,
            tool_calls: tool_calls,
            _native_content: blocks
          }

          usage = resp[:usage] || {}
          normalized_usage = {
            prompt_tokens: usage[:input_tokens],
            completion_tokens: usage[:output_tokens],
            total_tokens: (usage[:input_tokens] || 0) + (usage[:output_tokens] || 0)
          }
          # Prompt tokens served from the prompt cache: the hop log shows whether the prefix stayed stable.
          normalized_usage[:cache_read_input_tokens] = usage[:cache_read_input_tokens] if usage.key?(:cache_read_input_tokens)
          normalized_usage[:cache_creation_input_tokens] = usage[:cache_creation_input_tokens] if usage.key?(:cache_creation_input_tokens)
          {
            id: resp[:id],
            object: 'chat.completion',
            model: resp[:model],
            stop_reason: resp[:stop_reason],
            usage: normalized_usage,
            choices: [{ index: 0, message: msg, finish_reason: resp[:stop_reason] }],
            assistant_message: msg
          }
        end

        private_class_method def self.reasoning_efforts(opts = {})
          model = opts[:model].to_s.downcase
          stamp = '(?:-\d{8})?(?:\z|-)'
          return { efforts: [], default: nil } unless model.match?(/\Aclaude-/i)

          patterns = [
            /claude-opus-4-[5-8]#{stamp}/i,
            /claude-sonnet-4-6#{stamp}/i,
            /claude-(?:opus|sonnet)-5(?:-5)?#{stamp}/i,
            /claude-haiku-5-5#{stamp}/i,
            /claude-fable-5(?:-1)?#{stamp}/i,
            /claude-mythos-(?:5(?:-1)?|preview)#{stamp}/i
          ]
          return { efforts: [], default: nil } unless patterns.any? { |pattern| model.match?(pattern) }

          efforts = %w[low medium high]
          newer = [
            /claude-opus-4-[78]#{stamp}/i,
            /claude-(?:opus|sonnet)-5(?:-5)?#{stamp}/i,
            /claude-haiku-5-5#{stamp}/i,
            /claude-fable-5(?:-1)?#{stamp}/i,
            /claude-mythos-(?:5(?:-1)?|preview)#{stamp}/i
          ]
          efforts << 'xhigh' if newer.any? { |pattern| model.match?(pattern) }
          claude5 = [
            /claude-(?:opus|sonnet)-5(?:-5)?#{stamp}/i,
            /claude-haiku-5-5#{stamp}/i,
            /claude-fable-5(?:-1)?#{stamp}/i,
            /claude-mythos-(?:5(?:-1)?|preview)#{stamp}/i
          ]
          efforts << 'max' if claude5.any? { |pattern| model.match?(pattern) }
          default = model.match?(/claude-(?:opus-5-5|haiku-5-5)#{stamp}/i) ? 'medium' : 'high'
          { efforts: efforts, default: default }
        end

        private_class_method def self.anth_tool_choice(opts = {})
          choice = opts[:choice]
          mapped = case choice
                   when 'none', :none then { type: 'none' }
                   when 'required', :required, 'any', :any then { type: 'any' }
                   when Hash
                     fn = choice[:function] || choice['function'] || choice
                     { type: 'tool', name: fn[:name] || fn['name'] }
                   else
                     { type: 'auto' }
                   end
          return { type: 'auto' } if !forced_tool_choice?(model: opts[:model]) && %w[any tool].include?(mapped[:type].to_s)

          mapped
        end

        # Claude Mythos 5.1, Fable 5.1, Opus 5.5, and Sonnet 5.5 reject forced tool use.
        # Mythos 5 still accepts type any/tool, so match the documented ids, not every Mythos model.
        private_class_method def self.forced_tool_choice?(opts = {})
          model = opts[:model].to_s
          return false if model.match?(/claude-(?:mythos|fable)-5-1(?:-|\z)/i)
          return false if model.match?(/claude-(?:opus|sonnet)-5-5(?:-|\z)/i)

          true
        end

        # Supported Method Parameters::
        # response = PWN::AI::Providers::Anthropic.chat(
        #   request: 'required - message to Anthropic',
        #   model: 'optional - model to use for text generation (defaults to PWN::Config::Env[:ai][:providers][:anthropic][:model])',
        #   temp: 'optional - creative response float (defaults to PWN::Config::Env[:ai][:providers][:anthropic][:temp])',
        #   system_role_content: 'optional - context to set up the model behavior for conversation (Default: PWN::Config::Env[:ai][:providers][:anthropic][:system_role_content])',
        #   response_history: 'optional - pass response back in to have a conversation',
        #   speak_answer: 'optional speak answer using PWN::Comms::Voice.text_to_speech (Default: nil)',
        #   timeout: 'optional timeout in seconds (defaults to 900)',
        #   spinner: 'optional - display spinner (defaults to false)'
        # )

        public_class_method def self.chat(opts = {})
          engine = PWN::AI::HttpRetry.provider_config(engine: :anthropic)
          request = opts[:request]
          max_prompt_length = engine[:max_prompt_length] ||= 200_000
          request_trunc_idx = ((max_prompt_length - 1) / 3.36).floor
          request = request[0..request_trunc_idx]

          model = opts[:model] ||= engine[:model]
          raise 'ERROR: Model is required.  Call #get_models method for details' if model.nil?

          temp = opts[:temp].to_f ||= engine[:temp].to_f
          temp = 1 if temp.zero?

          rest_call = 'messages'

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
            max_tokens: engine[:max_tokens] || 128_000,
            temperature: temp,
            system: system_role_content,
            messages: []
          }

          if response_history[:choices].length > 1
            response_history[:choices][1..].each do |message|
              next if message[:role] == 'system'

              http_body[:messages].push(role: message[:role].to_s, content: message[:content].to_s)
            end
          end

          http_body[:messages].push(role: 'user', content: request)

          timeout = opts[:timeout]
          spinner = opts[:spinner]

          response = anthropic_rest_call(
            http_method: :post,
            rest_call: rest_call,
            http_body: http_body,
            timeout: timeout,
            spinner: spinner
          )

          json_resp = JSON.parse(response, symbolize_names: true)
          raise "Anthropic API Error: #{json_resp[:error] || json_resp}" if json_resp[:error] || json_resp[:type] == 'error'

          assistant_content = if json_resp[:content] && json_resp[:content].is_a?(Array) && json_resp[:content].first
                                json_resp[:content].first[:text]
                              else
                                ''
                              end
          assistant_resp = {
            role: 'assistant',
            content: assistant_content
          }

          # Build choices for PWN compatibility: [system, ...history..., user, assistant]
          json_resp[:choices] = [system_role] + http_body[:messages]
          json_resp[:choices].push(assistant_resp)

          # Ensure compatibility fields
          json_resp[:id] ||= "msg_#{SecureRandom.hex(8)}"
          json_resp[:object] ||= 'message'
          json_resp[:model] ||= model

          if json_resp[:usage].is_a?(Hash)
            inp_tokens = json_resp[:usage][:input_tokens] || 0
            out_tokens = json_resp[:usage][:output_tokens] || 0
            json_resp[:usage][:total_tokens] = inp_tokens + out_tokens
          else
            json_resp[:usage] = { input_tokens: 0, output_tokens: 0, total_tokens: 0 }
          end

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
          # Authentication: #{AUTH_GUIDANCE}

          # Retired enrollment entry point: raises setup instructions without reading credentials.
          #{self}.obtain_oauth_bearer_token

          # Retired refresh entry point: raises setup instructions without contacting the provider.
          #{self}.refresh_oauth_bearer_token

          # List models accessible to the configured Claude API credentials.
          #{self}.get_models(
            non_interactive: 'optional - true forbids an API key prompt',
            timeout: 'optional - request timeout in seconds',
            quiet: 'optional - suppress transport retry notices'
          )

          # Return one model record. Pricing is included only when that record publishes it.
          #{self}.get_model(
            name: 'required - model id',
            timeout: 'optional - seconds (default 15)',
            fallback: 'optional - false skips the full catalog when the direct route misses'
          )

          # Native tool-calling adapter for PWN::AI::Agent::Loop
          #{self}.chat_with_tools(
            assistant_message: 'optional - <same hash> }',
            messages: 'required - OpenAI-format messages array (system/user/assistant/tool)',
            tools: 'optional - OpenAI tools array [{type:function, function:{...}}]',
            tool_choice: 'optional - auto | none | required | {type:function, function:{name:..}}',
            model: 'optional - overrides PWN::Config::Env[:ai][:providers][:anthropic][:model]',
            temp: 'optional - temperature (defaults to PWN::Config::Env[:ai][:providers][:anthropic][:temp] || 1)',
            max_tokens: 'optional - defaults to PWN::Config::Env[:ai][:providers][:anthropic][:max_tokens] || 128_000',
            reasoning_effort: 'optional - output_config.effort when the model supports it',
            think: 'optional - false omits adaptive thinking when an effort is set',
            timeout: 'optional - seconds (default 900)',
            spinner: 'optional - display spinner (default false)'
          )

          # Run chat and return its result
          #{self}.chat(
            request: 'required - message to Anthropic',
            model: 'optional - model to use for text generation (defaults to PWN::Config::Env[:ai][:providers][:anthropic][:model])',
            temp: 'optional - creative response float (defaults to PWN::Config::Env[:ai][:providers][:anthropic][:temp])',
            system_role_content: 'optional - context to set up the model behavior for conversation (Default: PWN::Config::Env[:ai][:providers][:anthropic][:system_role_content])',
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
