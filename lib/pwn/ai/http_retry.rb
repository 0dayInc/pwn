# frozen_string_literal: true

module PWN
  module AI
    # Shared REST timeout / 429 / ReadTimeout policy for every AI provider.
    # Default wall clock per attempt is 180s with up to 5 attempts (≈900s total).
    # Short quiet sidecar hops stay single-shot.
    module HttpRetry
      DEFAULT_TIMEOUT_S = 180
      DEFAULT_MAX_ATTEMPTS = 5

      public_class_method def self.timeout_s(opts = {})
        return DEFAULT_TIMEOUT_S unless opts.is_a?(Hash)

        t = opts[:timeout].to_i
        t.positive? ? t : DEFAULT_TIMEOUT_S
      end

      public_class_method def self.max_attempts(opts = {})
        return 1 if Thread.current[:pwn_provider_attempt_owner] || Thread.current[:pwn_request_runtime]
        return 1 unless opts.is_a?(Hash)

        n = opts[:max_attempts].to_i
        return n if n.positive?
        return 1 if opts[:quiet]
        return 1 if opts[:timeout].to_i.positive? && opts[:timeout].to_i < DEFAULT_TIMEOUT_S

        DEFAULT_MAX_ATTEMPTS
      end

      # Resolve provider defaults from the active request without mutating Env.
      public_class_method def self.provider_config(opts = {})
        engine = opts[:engine]
        title_config = Thread.current[:pwn_session_title_config]
        if title_config.is_a?(Hash)
          slot = title_config.dig(:providers, engine) || title_config[engine]
          return slot if slot
        end

        owner = Thread.current[:pwn_request_runtime]
        return owner.provider_config(engine) if owner.respond_to?(:provider_config)

        return nil unless defined?(PWN::Config::Env)

        # A slot that exists under ai.providers is authoritative even when it is malformed,
        # so the caller can reject it instead of silently reading a flat mapping.
        providers = PWN::Config::Env.dig(:ai, :providers)
        return providers[engine] if providers.is_a?(Hash) && providers.key?(engine)

        PWN::Config::Env.dig(:ai, engine)
      end

      # An explicit access denial takes precedence over timeout text in a diagnostic.
      public_class_method def self.denial_status(opts = {})
        error = opts[:error]
        return unless error.respond_to?(:http_code)

        case error.http_code
        when 401, '401' then 401
        when 403, '403' then 403
        end
      end

      public_class_method def self.retryable?(opts = {})
        return false if denial_status(opts)

        err = opts[:error]
        msg = err.respond_to?(:message) ? err.message.to_s : err.to_s
        msg = opts[:message].to_s if msg.empty?
        # A stream that stops before its terminal frame (Ollama reloading the
        # model, a reset mid-reply) is as transient as a 504: retry the same
        # payload instead of ending the mission with no final text.
        msg.match?(/HTTP 50[234]|Gateway Time-out|stream absolute timeout|ReadTimeout|::Net::ReadTimeout|Timed out reading/i) ||
          msg.match?(/incomplete (?:native |openai-compat )?stream|malformed native stream|missing terminal (?:done frame|event)|end of file reached|unexpected EOF|Connection reset|Broken pipe|ECONNRESET|EPIPE/i)
      rescue StandardError
        false
      end

      public_class_method def self.retry_after_s(opts = {})
        retry_count = [opts[:retry_count].to_i, 1].max
        headers = {}
        resp = opts[:response]
        headers = resp.headers if resp.respond_to?(:headers) && resp.headers
        ra = headers[:retry_after] || headers['retry-after'] || headers['Retry-After']
        if ra.to_s.match?(/\A\d+(\.\d+)?\z/)
          n = ra.to_f
          return n if n.positive?
        end

        [2**retry_count, 60].min.to_f
      end

      public_class_method def self.quota_exhausted?(opts = {})
        err = opts[:error]
        blob = err.respond_to?(:message) ? err.message.to_s : err.to_s
        blob = opts[:message].to_s if blob.empty?
        if err.respond_to?(:response) && err.response
          blob = "#{blob} #{err.response}"
          blob = "#{blob} #{err.response.body}" if err.response.respond_to?(:body)
        end
        blob.match?(/insufficient_quota|credit_balance_exhausted|exceeded your current quota|billing_not_active|spend.?limit|no credits remaining/i)
      rescue StandardError
        false
      end

      public_class_method def self.quota_message(opts = {})
        err = opts[:error]
        blob = ''
        blob = err.message.to_s if err.respond_to?(:message)
        if err.respond_to?(:response) && err.response
          blob = "#{blob} #{err.response}"
          blob = "#{blob} #{err.response.body}" if err.response.respond_to?(:body)
        end
        blob = opts[:message].to_s if blob.strip.empty?
        url = blob[%r{https://platform\.openai\.com/settings/organization/billing/?}] ||
              'https://platform.openai.com/settings/organization/billing/'
        'OpenAI API has no credits (insufficient_quota / credit_balance_exhausted). ' \
          "Add prepaid API credits at #{url} — a ChatGPT Plus/Pro plan does not fund api.openai.com. " \
          'Then retry; /model openai stays selected.'
      end

      # Response headers that explain a refusal without echoing the request:
      # the edge that answered (cf-ray / cf-mitigated / server), the request id
      # the provider can look up, the media type and any Retry-After.
      DIAGNOSTIC_HEADERS = %w[
        content_type content_length date server via retry_after
        cf_ray cf_mitigated cf_cache_status x_request_id request_id x_amzn_requestid
      ].freeze

      # The first HTTP response carried by an exception or its causes.
      # Provider wrappers often re-raise plain RuntimeErrors around a
      # RestClient::ExceptionWithResponse; the response survives as the cause.
      public_class_method def self.http_response(opts = {})
        err = opts[:error]
        depth = 0
        while err && depth < 6
          resp = err.respond_to?(:response) ? err.response : nil
          return resp if resp.respond_to?(:code) && resp.respond_to?(:body)

          err = err.respond_to?(:cause) ? err.cause : nil
          depth += 1
        end
        nil
      end

      # Status, diagnostic headers and the WHOLE response body of a provider
      # refusal, redacted (never shortened): the body is the only place a
      # 403 explains itself (edge block page, policy code, plan restriction).
      # Request headers are never read, so credentials cannot leak through here.
      public_class_method def self.response_detail(opts = {})
        resp = opts[:response] || http_response(error: opts[:error])
        return nil unless resp.respond_to?(:code) && resp.respond_to?(:body)

        raw = resp.respond_to?(:headers) ? resp.headers : nil
        raw = {} unless raw.is_a?(Hash)
        headers = raw.each_with_object({}) do |(key, val), acc|
          name = key.to_s.downcase.tr('-', '_')
          acc[name] = Array(val).join(', ') if DIAGNOSTIC_HEADERS.include?(name)
        end
        body = resp.body.to_s.dup.force_encoding(Encoding::UTF_8).scrub
        body = scrub_request_credentials(response: resp, body: body)
        body = PWN::Redaction.redact(value: body) if defined?(PWN::Redaction)
        { status: resp.code.to_i, headers: headers, body: body }
      rescue StandardError
        nil
      end

      # Some APIs echo the rejected credential inside a 401/403 body. Every
      # credential-bearing header value of the request that produced the
      # response is scrubbed from the body before it is logged or published.
      private_class_method def self.scrub_request_credentials(opts = {})
        body = opts[:body].to_s
        resp = opts[:response]
        req = resp.respond_to?(:request) ? resp.request : nil
        headers = if req.respond_to?(:processed_headers)
                    req.processed_headers
                  elsif req.respond_to?(:headers)
                    req.headers
                  end
        return body unless headers.is_a?(Hash)

        headers.each do |name, value|
          next unless name.to_s.match?(/authorization|api[-_]?key|cookie|token|secret/i)

          Array(value).flat_map { |val| val.to_s.split(/[\s;,]+/) }.each do |piece|
            body = body.gsub(piece, '[REDACTED:credential]') if piece.length >= 8
          end
        end
        body
      rescue StandardError
        body
      end

      # One line of provider prose lifted from a refusal body: a JSON error
      # code/message, else the title of an HTML edge page, else the first line.
      public_class_method def self.response_message(opts = {})
        detail = opts[:detail] || response_detail(opts)
        body = detail.is_a?(Hash) ? detail[:body].to_s.strip : ''
        return '' if body.empty?

        if body.start_with?('{')
          data = begin
            JSON.parse(body, max_nesting: 16)
          rescue JSON::ParserError
            nil
          end
          if data.is_a?(Hash)
            error = data['error'].is_a?(Hash) ? data['error'] : data
            code = [error['code'], data['code'], error['type']].grep(String).reject(&:empty?).first
            text = [error['message'], error['error'], data['message'], data['error'], data['detail']].grep(String).reject(&:empty?).first
            line = [code, text].compact.join(': ')
            return line.gsub(/\s+/, ' ').strip[0, 512] unless line.empty?
          end
        end
        if body.match?(/\A\s*<(?:!doctype|html)/i)
          title = body[%r{<title>(.*?)</title>}im, 1].to_s.gsub(/\s+/, ' ').strip
          return title.empty? ? 'HTML page' : "HTML page: #{title}"
        end

        body.lines.first.to_s.gsub(/\s+/, ' ').strip[0, 512]
      end

      # What a 401/403 body says refused the request, as a decision class:
      #   :credentials  the token or key itself (401, invalid/expired key)
      #   :quota        billing, credits or spend limits
      #   :policy       the content of THIS payload (moderation / policy code)
      #   :edge         a CDN/WAF block page answered instead of the provider
      #   :plan         model or effort not included in the subscription/plan
      #   :access       any other denial the provider did not explain
      # nil when the error is not an explicit 401/403.
      public_class_method def self.denial_kind(opts = {})
        detail = opts[:detail] || response_detail(opts)
        status = detail.is_a?(Hash) ? detail[:status] : denial_status(opts)
        return nil unless [401, 403].include?(status)
        return :credentials if status == 401
        return :access unless detail.is_a?(Hash)

        headers = detail[:headers] || {}
        body = detail[:body].to_s
        html = body.match?(/\A\s*<(?:!doctype|html)/i)
        return :edge if headers.key?('cf_mitigated') || (html && body.match?(/cloudflare|attention required|you have been blocked|access denied|request blocked|web application firewall|security service/i))

        said = response_message(detail: detail).downcase
        return :quota if said.match?(/quota|credit|billing|spend.?limit|insufficient_funds/)
        # A model-safety refusal delivered as a 403: x.ai answers
        # {"code":"permission-denied","error":"I'm sorry, I can't help with that request."}
        return :policy if said.match?(/content.?policy|moderation|safety|violat|unsafe|flagged|blocked content|prohibited|can.?t help with|cannot help with|unable to (?:help|assist) with|not able to (?:help|assist) with|i.?m sorry|refus/)
        return :credentials if said.match?(/invalid (?:api )?key|invalid token|expired token|unauthenticated|authentication|incorrect api key|api key not valid/)
        return :plan if said.match?(/subscription|plan|tier|not (?:available|enabled|included|supported) (?:on|for|with)|model_not_found|does not have access|no access to (?:the )?model/)
        return :edge if html

        :access
      end

      # Tees provider REST events into the open pwn-ai DEBUG RN log and STDERR.
      # A response carried by the error adds its status, diagnostic headers and
      # whole redacted body to the RN line; the console gets the status and the
      # provider's one-line explanation.
      public_class_method def self.report_event(opts = {})
        return unless opts.is_a?(Hash)

        label = opts[:label].to_s
        label = 'ai' if label.empty?
        err = opts[:error]
        extra = opts[:extra].to_s
        meth = opts[:http_method].to_s.upcase
        call = opts[:rest_call].to_s
        klass = err ? err.class : 'Error'
        msg = err ? err.message : extra
        line = "[pwn-ai/#{label}] #{klass}: #{msg} (#{meth} #{call} #{extra})".strip
        detail = err ? response_detail(error: err) : nil
        if detail
          said = response_message(detail: detail)
          line = "#{line} http_status=#{detail[:status]}#{" provider_said=#{said}" unless said.empty? || msg.to_s.include?(said)}"
        end
        which = opts[:which_self] || self
        if defined?(PWN::Log::Log) && PWN::Log::Log.debug_enabled?
          rn = detail ? "#{line}\nhttp_headers=#{detail[:headers].inspect}\nhttp_body=#{detail[:body]}" : line
          PWN::Log::Log.progress(msg: rn, which_self: which, cap: 0, keep_newlines: true)
        end
        warn line unless opts[:quiet]
        line
      end

      public_class_method def self.authors
        "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
      end

      public_class_method def self.help
        puts "USAGE:
          # Run timeout s and return its result
          #{self}.timeout_s(
            timeout: 'optional - seconds to wait before giving up'
          )

          # Run max attempts and return its result
          #{self}.max_attempts(
            max_attempts: 'optional - max attempts value consumed by #max_attempts',
            quiet: 'optional - quiet value consumed by #max_attempts',
            timeout: 'optional - seconds to wait before giving up'
          )

          # Resolve isolated provider configuration for the active request.
          #{self}.provider_config(
            engine: 'required - provider symbol whose request-owned defaults to read'
          )
          # Read an explicit HTTP 401 or 403 without inspecting the response body.
          #{self}.denial_status(
            error: 'required - provider exception; returns the denial status or nil'
          )

          # Run retryable and return its result
          #{self}.retryable?(
            error: 'optional - error value consumed by #retryable?',
            message: 'required - message value consumed by #retryable?'
          )

          # Seconds to sleep after a 429 (Retry-After, else exponential 2..60).
          #{self}.retry_after_s(
            retry_count: 'optional - 1-based attempt used for exponential fallback',
            response: 'optional - RestClient response with Retry-After header'
          )

          # True when a 429 body is billing/quota, not a retryable rate limit.
          #{self}.quota_exhausted?(
            error: 'optional - exception whose message/response body is inspected',
            message: 'optional - raw error text when error is omitted'
          )

          # Operator-facing line for a billing/quota 429 (do not retry).
          #{self}.quota_message(
            error: 'optional - exception whose response body may contain the billing URL',
            message: 'optional - raw error text when error is omitted'
          )

          # Tees provider REST events into the open pwn-ai DEBUG RN log and STDERR
          #{self}.report_event(
            label: 'required - label value consumed by #report_event',
            error: 'optional - error value consumed by #report_event',
            extra: 'optional - extra value consumed by #report_event',
            http_method: 'optional - http method value consumed by #report_event',
            rest_call: 'optional - rest call value consumed by #report_event',
            which_self: 'optional - which self value consumed by #report_event (defaults to self)',
            quiet: 'optional - quiet value consumed by #report_event'
          )

          # The first HTTP response carried by an exception or its causes (nil when none).
          #{self}.http_response(
            error: 'required - exception whose chain is searched for a RestClient response'
          )

          # Status, diagnostic headers and the whole redacted body of a provider response.
          #{self}.response_detail(
            error: 'optional - exception whose response is described',
            response: 'optional - RestClient response to describe instead of searching the error'
          )

          # One line of provider prose from a refusal body (JSON code/message, HTML title, first line).
          #{self}.response_message(
            detail: 'optional - Hash from #response_detail',
            error: 'optional - exception to describe when detail is omitted'
          )

          # Decision class of a 401/403: :credentials, :quota, :policy, :edge, :plan or :access (nil otherwise).
          #{self}.denial_kind(
            detail: 'optional - Hash from #response_detail',
            error: 'optional - exception to classify when detail is omitted'
          )

          # Print the AUTHOR(S) string for this module.
          #{self}.authors
        "
        constants.sort
      end
    end
  end
end
