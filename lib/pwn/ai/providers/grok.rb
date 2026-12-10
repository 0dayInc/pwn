# frozen_string_literal: true

require 'json'
require 'logger'
require 'rest-client'
require 'timeout'
require 'uri'
require 'base64'
require 'pwn/ai/providers'

module PWN
  module AI
    module Providers
      # This plugin interacts with xAI's Grok API, similar to the Grok plugin.
      # It provides methods to list models, generate completions, and chat.
      # API documentation: https://docs.x.ai/docs
      # Obtain an API key from https://x.ai/api
      module Grok
        # A model-request 403 is still a denial. The fixed explanations cover
        # the plan/effort restrictions the regexes recognise; otherwise the
        # provider's own (redacted) explanation is published, because a 403
        # that is an edge block page or a policy code is only diagnosable
        # from its body. The whole body reaches the RN log via
        # PWN::AI::HttpRetry.response_detail; credentials never do.
        class AccessDenied < RestClient::Forbidden
          LEVELS = %w[low medium high xhigh].freeze
          PARAMS = %w[reasoning_effort reasoning.effort].freeze
          OTHER_CODES = %w[model_not_found insufficient_quota credit_balance_exhausted billing_not_active content_policy_violation].freeze
          EFFORT = /(?:the |this )?(?:selected |requested |specified )?(?:parameter )?reasoning effort(?: level| setting| parameter)?/
          SCOPE = /(?:your |this |the )?(?:current |selected )?(?<scope>subscription(?: tier| plan| level)?|plan(?: tier)?|tier|model)/
          UNAVAILABLE = /(?:not (?:currently )?(?:available|supported|allowed|enabled|included|permitted)|unavailable|unsupported|disabled)/
          DENIES = /(?:does not|doesnt|cannot|cant) (?:currently )?(?:include|support|allow|enable|use|access|have access to)/
          EFFORT_DISABLED = /\A#{EFFORT} (?:is )?#{UNAVAILABLE} (?:on|for|in|with|by|under) #{SCOPE}\z/
          SCOPE_DENIES = /\A#{SCOPE} #{DENIES} #{EFFORT}\z/
          UPGRADE = /(?:requires|is only available (?:to|on|with|for)) (?:a |an )?(?:(?:higher|paid|upgraded|premium|supergrok(?: heavy)?) )?(?:subscription(?: tier)?|plan|tier|subscribers?)/

          attr_reader :reason, :kind

          def explain(effort:, model:)
            label = LEVELS.include?(effort) ? "the \"#{effort}\" reasoning effort" : 'the requested reasoning effort'
            restricted = restriction(effort, model)
            @reason = case restricted
                      when :subscription then "Your current Grok subscription does not include #{label}. Use /model grok to select a different effort."
                      when :model then "The selected Grok model does not support #{label}. Choose a different model or reasoning setting."
                      when :effort then "Grok rejected #{label} without specifying why. Use /model grok to select a different effort."
                      end
            detail = PWN::AI::HttpRetry.response_detail(response: response)
            @kind = restricted ? :plan : (PWN::AI::HttpRetry.denial_kind(detail: detail) || :access)
            said = PWN::AI::HttpRetry.response_message(detail: detail)
            ray = detail && detail[:headers]['cf_ray'] ? ", cf-ray #{detail[:headers]['cf_ray']}" : ''
            explained = @reason || (said.empty? ? 'Check access to the selected model and endpoint.' : "Provider said: #{said}")
            self.message = "Grok denied the request (HTTP 403#{ray}, #{@kind}). #{explained}"
            self
          end

          private

          def restriction(effort, model)
            return unless effort.is_a?(String) && !effort.empty?

            body = http_body
            return unless body.is_a?(String) && body.bytesize <= 16_384

            data = if body.lstrip.start_with?('{')
                     JSON.parse(body, max_nesting: 16)
                   elsif !body.lstrip.start_with?('[', '<') && http_headers&.[](:content_type).to_s.split(';', 2).first == 'text/plain'
                     { 'message' => body }
                   end
            return unless data.is_a?(Hash)

            error = data['error']
            details = error.is_a?(Hash) ? error : data
            param = details['param'] || data['param']
            return if param && !PARAMS.include?(param)

            codes = [data['code'], details['code'], details['type']].grep(String).map { |s| s.downcase.tr('-', '_') }.uniq
            return if codes.intersect?(OTHER_CODES)

            fallback = nil
            [*codes, details['message'], error].grep(String).each do |value|
              cause = stated_restriction(effort, model, !param.nil?) { value }
              return cause if %i[subscription model].include?(cause)

              fallback ||= cause
            end
            fallback
          rescue StandardError
            nil # An unreadable or unexpected error body cannot change the HTTP outcome.
          end

          # Match an explicit relationship in a single clause, not a bag of
          # words such as "model denied; check subscription; effort=high".
          def stated_restriction(effort, model, scoped)
            text = yield.downcase.delete(%q('"`‘’“”)).gsub('reasoning.effort', 'reasoning effort')
            text = text.gsub(/\b(?:model )?#{Regexp.escape(model)}\b/, 'model') if model.is_a?(String) && model.match?(/\Agrok-[a-z0-9.-]{1,64}\z/)
            fallback = nil
            text.tr('_=:-', '    ').split(/[.;!,?\n]/).each do |part|
              clause = part.split.join(' ').sub(/\A(?:permission denied|access denied|forbidden) /, '')
              clause = clause.gsub(/\b(low|medium|high|xhigh) reasoning effort\b|\breasoning effort (?:level |of )?(low|medium|high|xhigh)\b/) do
                (Regexp.last_match(1) || Regexp.last_match(2)) == effort ? 'reasoning effort' : 'other effort'
              end
              if scoped
                return :subscription if clause.match?(/\A(?:(?:higher |paid )?(?:subscription|plan|tier)(?: tier)? (?:is )?required|insufficient subscription tier)\z/)

                clause = clause.sub(/\bthis (?:setting|parameter|value)\b/, 'reasoning effort')
                clause = "reasoning effort #{clause}" if clause.match?(/\A(?:#{UNAVAILABLE}|requires)\b/)
              end
              source = clause.match(EFFORT_DISABLED) || clause.match(SCOPE_DENIES)
              return source[:scope] == 'model' ? :model : :subscription if source
              return :subscription if clause.match?(/\A(?:using )?#{EFFORT} #{UPGRADE}\z/)

              fallback = :effort if clause.match?(/\A(?:unsupported #{EFFORT}|#{EFFORT} (?:is )?#{UNAVAILABLE})\z/)
            end
            fallback
          end
        end

        # Internal helper: true when +opts[:value]+ is a *real* configured value coming
        # from PWN::Config::Mgmt / pwn-vault (i.e. not nil, not blank, and not one of
        # the "optional - ..." / "required - ..." placeholder strings that
        # PWN::Config::Mgmt.default_env writes into a fresh ~/.pwn/pwn.yaml).
        # Used so OAuth + API key resolution behaves correctly regardless of
        # whether the user edited every field.
        private_class_method def self.real_config_value?(opts = {})
          s = opts[:value].to_s.b.strip
          return false if s.empty?
          return false if s.match?(/\A(optional|required)\b/i)

          true
        end

        # ------------------------------------------------------------------
        # Grok OAuth uses a public client, with no client secret. xAI decides
        # account eligibility and granted access. Device authorization is explicit;
        # silent renewal is possible only when a refresh token has been issued.
        # ------------------------------------------------------------------
        XAI_OAUTH_ISSUER     = 'https://auth.x.ai'
        XAI_OAUTH_DEVICE_URI = "#{XAI_OAUTH_ISSUER}/oauth2/device/code".freeze
        XAI_OAUTH_TOKEN_URI  = "#{XAI_OAUTH_ISSUER}/oauth2/token".freeze
        # Public Grok CLI client_id.
        XAI_OAUTH_CLIENT_ID  = 'b1a00492-073a-47ea-816f-4c329264a828'
        XAI_OAUTH_SCOPE      = 'openid profile email offline_access grok-cli:access api:access'
        # RestClient falls back to its global logger for log: false or nil. Its
        # request trace includes form secrets and the entire Authorization header.
        CREDENTIAL_HTTP = { verify_ssl: true, max_redirects: 0, log: Logger.new(nil) }.freeze
        REGISTRATION_MISMATCH = 'Saved Grok OAuth credentials do not match this registration. Check the client ID and token endpoint before enrolling again.'
        REFRESH_GUIDANCE = 'The saved refresh token no longer renews this grant (rotated by another pwn process, revoked, or expired): ' \
                           'run PWN::AI::Providers::Grok.obtain_oauth_bearer_token to enroll again, or set ai.providers.grok.key.'
        class OAuthError < RuntimeError; end
        private_constant :CREDENTIAL_HTTP, :OAuthError, :REGISTRATION_MISMATCH, :REFRESH_GUIDANCE

        private_class_method def self.configured_oauth
          engine = PWN::AI::HttpRetry.provider_config(engine: :grok)
          raise ArgumentError, 'Grok OAuth provider configuration must be a mapping.' unless engine.nil? || engine.is_a?(Hash)

          PWN::AI::ProviderAuth.options(engine || {})
        end

        # Request settings only: a blank or template value must not displace a configured endpoint.
        private_class_method def self.oauth_request_settings(opts = {})
          supplied = opts.fetch(:supplied)
          settings = opts.fetch(:saved).slice(:client_id, :scope, :token_uri, :timeout, :non_interactive)
          %i[client_id scope token_uri].each do |key|
            value = supplied[key]
            settings[key] = value if real_config_value?(value: value)
          end
          settings[:timeout] = supplied[:timeout] if supplied.key?(:timeout)
          settings
        end

        private_class_method def self.https_uri?(opts = {})
          value = opts[:value]
          return false unless value.is_a?(String) && value.ascii_only? && value.match?(/\A[!-~]+\z/)

          uri = URI.parse(value)
          uri.is_a?(URI::HTTPS) && !uri.host.to_s.empty? && uri.userinfo.nil? && uri.fragment.nil?
        rescue URI::Error
          false
        end

        private_class_method def self.oauth_token_uri(opts = {})
          uri = real_config_value?(value: opts[:value]) ? opts[:value] : XAI_OAUTH_TOKEN_URI
          raise ArgumentError, 'Grok OAuth token endpoint must be an absolute HTTPS URL without embedded credentials or a fragment.' unless https_uri?(value: uri)

          uri
        end

        private_class_method def self.positive_seconds(opts = {})
          value = opts[:value]
          value = Integer(value, 10, exception: false) if value.is_a?(String) && value.ascii_only? && value.match?(/\A\d+\z/)
          value if value.is_a?(Integer) && value.positive?
        end

        private_class_method def self.oauth_token?(opts = {})
          value = opts[:value]
          value.is_a?(String) && value.ascii_only? && value.match?(/\A[!-~]+\z/)
        end

        private_class_method def self.configured_token(opts = {})
          value = opts[:value]
          return unless real_config_value?(value: value)
          raise ArgumentError, 'Invalid Grok OAuth or API credential.' unless oauth_token?(value: value)

          value
        end

        private_class_method def self.oauth_text_option(opts = {})
          value = opts[:value]
          return opts[:default] unless real_config_value?(value: value)
          raise ArgumentError, 'Invalid Grok OAuth client ID or scope.' unless value.is_a?(String) && value.ascii_only? && value.match?(/\A[!-~][ -~]*\z/)

          value
        end

        # Snapshot the actual request route, not a mutable setting or a value from the grant response.
        private_class_method def self.oauth_registration(opts = {})
          {
            token_uri: oauth_token_uri(value: opts[:token_uri]).dup.freeze,
            client_id: oauth_text_option(value: opts[:client_id], default: XAI_OAUTH_CLIENT_ID).dup.freeze
          }.freeze
        end

        # The catalog may pass the live configuration itself. Keep a value snapshot
        # of the caller's grant, not the mutable Hash or unrelated prompt settings.
        private_class_method def self.caller_grant_state(opts = {})
          credentials = opts.slice(:bearer_token, :refresh_token).transform_values { |value| value.dup if value.is_a?(String) }
          credentials.merge(registration: oauth_registration(opts), bound: opts.key?(:grant_registration))
        end

        private_class_method def self.matching_registration?(opts = {})
          target = opts.fetch(:target)
          registration = opts.fetch(:registration)
          return false if target.key?(:grant_registration) && target[:grant_registration] != registration

          # Legacy saved tokens already belong to their configured (or default) route.
          # A fresh caller's standalone refresh token can instead inherit the operator's settings.
          saved_token = !opts[:caller] && %i[bearer_token refresh_token].any? { |key| real_config_value?(value: target[key]) }
          return oauth_registration(target) == registration if saved_token

          registration.all? { |key, value| !real_config_value?(value: target[key]) || target[key] == value }
        rescue ArgumentError
          false
        end

        private_class_method def self.check_refresh_registration!(opts = {})
          registration = opts.fetch(:registration)
          raise ArgumentError, REGISTRATION_MISMATCH unless matching_registration?(target: opts.fetch(:oauth), registration: registration, caller: true)

          sources = [opts.fetch(:saved)]
          if Thread.current[:pwn_request_runtime] && defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash)
            # Runtime settings can differ from the loaded configuration holding this same token.
            live = PWN::Config::Env.dig(:ai, :providers, :grok)
            sources << PWN::AI::ProviderAuth.options(live) if live.is_a?(Hash) && live[:oauth].is_a?(Hash)
          end
          sources.each do |source|
            next unless source[:refresh_token] == opts[:refresh_token]

            raise ArgumentError, REGISTRATION_MISMATCH unless matching_registration?(target: source, registration: registration)
          end
        end

        private_class_method def self.poll_time_left(opts = {})
          remaining = opts[:deadline] - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          raise 'xAI OAuth device flow timed out waiting for user approval.' unless remaining.positive?

          remaining
        end

        # Inspect the original status. RestClient's default handler follows redirects;
        # an OAuth error body (even one containing access_token) is never a grant.
        private_class_method def self.oauth_post(opts = {})
          stage = opts[:stage]
          timeout = opts.fetch(:timeout, 60)
          # A read timeout alone resets for every chunk, not for the whole reply.
          response = Timeout.timeout(timeout) do
            RestClient::Request.execute(
              method: :post, url: opts[:uri], payload: opts[:form],
              headers: { content_type: 'application/x-www-form-urlencoded', accept: 'application/json' },
              # Explicit nils override RestClient's netrc credentials for this public client.
              **CREDENTIAL_HTTP, timeout: timeout, user: nil, password: nil
            ) { |res| res }
          end
          data = JSON.parse(response.body)
          if data.is_a?(Hash)
            return data if response.code.between?(200, 299) && !data.key?('error')
            return data if opts[:poll] && response.code == 400 && !data.key?('access_token') && %w[authorization_pending slow_down access_denied expired_token].include?(data['error'])
          end

          raise OAuthError, "Invalid xAI OAuth #{stage} response (HTTP #{response.code}#{oauth_error_detail(data: data)})."
        rescue JSON::ParserError
          raise OAuthError, "Invalid xAI OAuth #{stage} response (HTTP #{response.code}).", cause: nil
        rescue Timeout::Error, RestClient::Exceptions::Timeout
          raise OAuthError, "xAI OAuth #{stage} request timed out.", cause: nil
        rescue RestClient::Exception, SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError
          raise OAuthError, "xAI OAuth #{stage} request failed.", cause: nil
        end

        # The OAuth error code is the diagnosis of a refused grant
        # (invalid_grant: a rotated or revoked refresh token; invalid_client:
        # the registration). Only a bare code from the RFC vocabulary is
        # published; the description and the rest of the body never are.
        private_class_method def self.oauth_error_detail(opts = {})
          data = opts[:data]
          return '' unless data.is_a?(Hash)

          code = data['error']
          code = code['code'] || code['type'] if code.is_a?(Hash)
          code = code.to_s[/\A[a-z][a-z0-9_]{0,63}\z/i]
          code ? ", #{code}" : ''
        rescue StandardError
          ''
        end

        private_class_method def self.store_oauth_grant(opts = {})
          data = opts[:data]
          oauth = opts[:oauth]
          access = data['access_token']
          refresh = data['refresh_token']
          type = data.fetch('token_type', 'Bearer')
          lifetime = positive_seconds(value: data['expires_in'])
          valid_access = oauth_token?(value: access) && !oauth_token_expiring?(token: access, skew: 0)
          valid_refresh = !data.key?('refresh_token') || (oauth_token?(value: refresh) && real_config_value?(value: refresh))
          raise OAuthError, 'Invalid xAI OAuth token response.' unless valid_access && valid_refresh && type.is_a?(String) && type.casecmp?('Bearer') && (!data.key?('expires_in') || lifetime)

          fields = { bearer_token: access, refresh_token: refresh || opts[:refresh_token], expires_at: (Time.now.to_i + lifetime if lifetime) }
          # A refresh grant may omit rotation; a new device approval may belong to
          # another account. Never pair its access token with an old refresh token.
          update = { oauth: fields, registration: opts.fetch(:registration), scope: opts[:scope], clear_refresh: opts[:enrollment] && !data.key?('refresh_token'), clear_expiry: lifetime.nil? }
          raise ArgumentError, 'Grok OAuth credentials changed while waiting for the provider; the returned grant was not saved.' unless caller_grant_state(oauth) == opts.fetch(:caller_state)
          raise ArgumentError, REGISTRATION_MISMATCH unless merge_oauth_fields(update.merge(target: oauth, caller: true))

          sync_oauth_into_env(update)
          persist_oauth_to_vault(update)
        end

        private_class_method def self.merge_oauth_fields(opts = {})
          target = opts[:target]
          oauth = opts[:oauth]
          registration = opts.fetch(:registration)
          return unless matching_registration?(opts)

          registration.each { |key, value| target[key] = value.dup unless target[key] == value }
          target[:grant_registration] = registration
          target[:scope] = opts[:scope].dup if opts[:scope] && !real_config_value?(value: target[:scope])
          %i[bearer_token refresh_token].each { |field| target[field] = oauth[field] if real_config_value?(value: oauth[field]) }
          target[:expires_at] = oauth[:expires_at] unless oauth[:expires_at].nil?
          target.delete(:refresh_token) if opts[:clear_refresh]
          target.delete(:expires_at) if opts[:clear_expiry]
          target
        end

        # Internal: decode a JWT payload (no sig verification) to read `exp`.
        private_class_method def self.jwt_exp(opts = {})
          seg = opts[:token].to_s.split('.')[1]
          return nil unless seg

          seg += '=' * ((4 - (seg.length % 4)) % 4)
          JSON.parse(Base64.urlsafe_decode64(seg))['exp']
        rescue StandardError
          nil
        end

        # JWT exp is a local cache hint, not signature verification. Respect the
        # earliest known expiry, including expires_at on an opaque access token.
        private_class_method def self.oauth_token_expiring?(opts = {})
          token = opts[:token]
          return true unless real_config_value?(value: token)

          cutoff = Time.now.to_i + opts.fetch(:skew, 120)
          expiries = [jwt_exp(token: token)]
          expiries << opts[:expires_at] if real_config_value?(value: opts[:expires_at])
          expiries.compact.any? do |expiry|
            expiry = positive_seconds(value: expiry) unless expiry.is_a?(Float) && expiry.finite?
            expiry.nil? || expiry <= cutoff
          end
        end

        # One renewal at a time for this process, and never with a refresh
        # token another holder already rotated. Before the network: the live
        # configuration (another thread) and the vault (another pwn process)
        # may hold a newer copy of this grant — a usable bearer is adopted
        # instead of a second refresh; a newer rotated refresh token replaces
        # ours. After a refusal: the vault is read once more, since the
        # rotation may have landed between our read and the request.
        private_class_method def self.renew_oauth_bearer(opts = {})
          oauth = opts[:oauth]
          PWN::AI::ProviderAuth.refresh_lock(engine: :grok) do
            # Another thread may have renewed this very mapping while we waited.
            return oauth[:bearer_token] if usable_bearer?(oauth: oauth)

            adopted = adopt_fresher_grant!(oauth: oauth)
            return adopted[:bearer] if adopted&.dig(:bearer)

            before = oauth[:refresh_token]
            begin
              bearer = refresh_oauth_bearer_token(oauth)
              oauth_debug(msg: "refresh ok (rotated=#{oauth[:refresh_token] != before} expires_at=#{oauth[:expires_at].inspect})")
              bearer
            rescue OAuthError => e
              oauth_debug(msg: "refresh refused: #{e.message}")
              adopted = adopt_fresher_grant!(oauth: oauth, force: true)
              raise unless adopted
              return adopted[:bearer] if adopted[:bearer]

              # A rotation another holder saved in between: once more with its token.
              refresh_oauth_bearer_token(oauth)
            end
          end
        end

        private_class_method def self.usable_bearer?(opts = {})
          oauth = opts[:oauth]
          oauth_token?(value: oauth[:bearer_token]) && !oauth_token_expiring?(token: oauth[:bearer_token], expires_at: oauth[:expires_at])
        end

        # { bearer: token } when a newer copy of this grant still has a usable
        # bearer, { bearer: nil } when a newer copy only lends its rotated
        # refresh token to the caller's mapping, nil when no copy is newer.
        private_class_method def self.adopt_fresher_grant!(opts = {})
          oauth = opts[:oauth]
          registration = oauth_registration(oauth)
          sources = {}
          if defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash)
            live = PWN::Config::Env.dig(:ai, :providers, :grok)
            sources['the live configuration'] = PWN::AI::ProviderAuth.options(live) if live.is_a?(Hash)
          end
          vault = PWN::AI::ProviderAuth.vault_oauth(engine: :grok, force: opts[:force])
          sources['the vault'] = vault[:oauth] if vault
          grant = PWN::AI::ProviderAuth.fresher_grant(
            current: oauth, candidates: sources.values,
            same_grant: ->(row) { same_grant?(row: row, registration: registration) },
            usable: ->(row) { usable_bearer?(oauth: row) }
          )
          return nil unless grant

          fields = grant[:oauth].slice(:bearer_token, :refresh_token, :expires_at).select { |_, value| real_config_value?(value: value.to_s) }
          update = { oauth: fields, registration: registration, clear_expiry: fields[:expires_at].nil? }
          merge_oauth_fields(update.merge(target: oauth, caller: true))
          sync_oauth_into_env(update)
          origin = sources.find { |_, row| row.equal?(grant[:oauth]) }&.first
          oauth_debug(msg: "adopted a #{grant[:usable] ? 'usable bearer' : 'rotated refresh token'} from #{origin}")
          { bearer: (fields[:bearer_token] if grant[:usable]) }
        rescue StandardError
          nil
        end

        private_class_method def self.same_grant?(opts = {})
          row = opts[:row]
          registration = opts[:registration]
          return false unless row.is_a?(Hash)
          return row[:grant_registration] == registration if row.key?(:grant_registration)

          oauth_registration(row) == registration
        rescue ArgumentError
          false
        end

        # The RN debug log carries the renewal story without any token.
        private_class_method def self.oauth_debug(opts = {})
          return unless defined?(PWN::Log::Log) && PWN::Log::Log.respond_to?(:debug_enabled?) && PWN::Log::Log.debug_enabled?

          PWN::Log::Log.progress(msg: "grok oauth #{opts[:msg]}", which_self: self)
        rescue StandardError
          nil
        end

        # Supported Method Parameters::
        # access_token = PWN::AI::Providers::Grok.refresh_oauth_bearer_token(
        #   refresh_token: 'required - xAI OAuth refresh_token',
        #   client_id:     'optional - defaults to public Grok-CLI client',
        #   token_uri:     'optional - defaults to https://auth.x.ai/oauth2/token'
        # )
        #
        # Exchanges the caller's refresh_token at the configured or supplied endpoint.
        # Saved refresh tokens cannot switch client IDs or token endpoints. On
        # success the caller's Hash receives the grant and its registration.
        # Only matching or unconfigured runtime and vault entries are updated.
        public_class_method def self.refresh_oauth_bearer_token(opts = {})
          raise ArgumentError, 'Grok OAuth options must be a mapping.' unless opts.is_a?(Hash)

          refresh_token = configured_token(value: opts[:refresh_token])
          raise ArgumentError, 'Grok OAuth refresh_token is required.' unless refresh_token

          saved = configured_oauth
          registration = oauth_registration(oauth_request_settings(supplied: opts, saved: saved))
          check_refresh_registration!(oauth: opts, saved: saved, registration: registration, refresh_token: refresh_token)
          caller_state = caller_grant_state(opts)

          data = oauth_post(
            stage: 'refresh', uri: registration[:token_uri],
            form: { grant_type: 'refresh_token', refresh_token: refresh_token, client_id: registration[:client_id] }
          )

          store_oauth_grant(oauth: opts, data: data, registration: registration, refresh_token: refresh_token, caller_state: caller_state)
          data['access_token']
        end

        # Mirror refreshed OAuth material into the request's runtime copy AND
        # PWN::Config::Env[:ai][:providers][:grok][:oauth]. Both hold this
        # grant: the runtime for the rest of this request, the live Env for
        # every other thread and the next request, which snapshots it. A
        # rotated refresh token left in only one of them is an HTTP 400 for
        # the other. Nested Env hashes are mutable even when Env is frozen.
        private_class_method def self.sync_oauth_into_env(opts = {})
          oauth = opts[:oauth]
          return false unless oauth.is_a?(Hash)

          synced = false
          if (runtime = Thread.current[:pwn_request_runtime])
            # The runtime replaces the whole mapping; update only a compatible registration.
            live = PWN::AI::ProviderAuth.options(runtime.provider_config(:grok))
            synced = merge_oauth_fields(opts.merge(target: live)) ? runtime.update_provider_oauth(:grok, live) : false
          end
          return synced unless defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash)

          engine = PWN::Config::Env.dig(:ai, :providers, :grok)
          return synced unless engine.is_a?(Hash)

          live = engine[:oauth]
          live = engine[:oauth] = PWN::AI::ProviderAuth.options(engine) unless live.is_a?(Hash)
          # A request-scoped registration never rewrites the console's own.
          return synced if runtime && oauth_registration(live) != opts.fetch(:registration)

          merge_oauth_fields(opts.merge(target: live)) || synced
        rescue StandardError
          false
        end

        # Persist refreshed Grok OAuth tokens into the encrypted pwn.yaml using
        # the SAME key + iv from pwn.yaml.decryptor (never mint new secrets).
        # When decryptor artifacts are missing / unreadable, leave the on-disk
        # vault untouched and emit an info line so the operator knows the new
        # bearer lives in-session only.
        private_class_method def self.persist_oauth_to_vault(opts = {})
          oauth = opts[:oauth]
          return false unless oauth.is_a?(Hash)
          return false unless real_config_value?(value: oauth[:bearer_token])

          issued = opts[:registration]
          return false unless issued.is_a?(Hash) && issued == oauth_registration(issued)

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

          unless File.exist?(env_path)
            puts '[*] INFO: Grok OAuth tokens updated in this session only; ' \
                 "persistence to #{env_path} skipped (missing vault)."
            return false
          end

          PWN::Vault.update(file: env_path, decryptor_file: dec_path) do |cfg|
            cfg[:ai] = {} unless cfg[:ai].is_a?(Hash)
            cfg[:ai][:providers] = {} unless cfg[:ai][:providers].is_a?(Hash)
            cfg[:ai][:providers][:grok] = {} unless cfg[:ai][:providers][:grok].is_a?(Hash)
            vault_oauth = cfg[:ai][:providers][:grok][:oauth]
            vault_oauth = cfg[:ai][:providers][:grok][:oauth] = PWN::AI::ProviderAuth.options(cfg[:ai][:providers][:grok]) unless vault_oauth.is_a?(Hash)

            # Exit the transaction before publication if this vault belongs to a different registration.
            return false unless merge_oauth_fields(opts.merge(target: vault_oauth))
          end
          PWN::AI::ProviderAuth.vault_seen!(engine: :grok)

          true
        rescue StandardError => e
          warn "[!] Grok OAuth vault persistence failed (session tokens still updated): #{e.class}"
          false
        end

        # Supported Method Parameters::
        # bearer = PWN::AI::Providers::Grok.obtain_oauth_bearer_token(
        #   client_id: 'optional - xAI OAuth Client ID (defaults to public Grok-CLI client)',
        #   scope:     'optional - space-delimited scopes (defaults to XAI_OAUTH_SCOPE)',
        #   timeout:   'optional - seconds to wait for user consent (default 300)',
        #   token_uri: 'optional - override the configured HTTPS token endpoint',
        #   non_interactive: 'optional - true forbids device enrollment'
        # )
        #
        # Runs the RFC 8628 OAuth 2.0 Device Authorization Grant against
        # auth.x.ai using xAI's public Grok-CLI client (no client_secret).
        # xAI determines the account's granted scopes and model access.
        #
        #   1. POST /oauth2/device/code    -> device_code, user_code, verification_uri
        #   2. User opens verification_uri_complete in a browser and approves.
        #   3. Poll POST /oauth2/token (grant_type=device_code) until access_token.
        #
        # On success the grant is cached with its client and token endpoint in
        # compatible live and vault entries. Unrelated registrations are left alone.
        # In a Ruby console, append `; nil` to avoid echoing the returned bearer.
        public_class_method def self.obtain_oauth_bearer_token(opts = {})
          raise ArgumentError, 'Grok OAuth options must be a mapping.' unless opts.is_a?(Hash)

          config = oauth_request_settings(supplied: opts, saved: configured_oauth)
          raise ArgumentError, 'Grok OAuth enrollment requires an interactive terminal.' if opts[:non_interactive] || !PWN::AI::ProviderAuth.interactive?(config)

          registration = oauth_registration(config)
          raise ArgumentError, REGISTRATION_MISMATCH unless matching_registration?(target: opts, registration: registration, caller: true)

          caller_state = caller_grant_state(opts)
          client_id = registration[:client_id]
          scope     = oauth_text_option(value: config[:scope], default: XAI_OAUTH_SCOPE)
          token_uri = registration[:token_uri]
          timeout   = positive_seconds(value: config.fetch(:timeout, 300))
          raise ArgumentError, 'Grok OAuth timeout must be a positive number of seconds.' unless timeout

          # -- Step 1: request device + user code -------------------------------
          deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
          dev = oauth_post(
            stage: 'device authorization', uri: XAI_OAUTH_DEVICE_URI,
            form: { client_id: client_id, scope: scope }, timeout: poll_time_left(deadline: deadline)
          )

          device_code   = dev['device_code']
          user_code     = dev['user_code']
          verify_uri    = dev.fetch('verification_uri_complete', dev['verification_uri'])
          interval      = positive_seconds(value: dev.fetch('interval', 5))
          expires_in    = positive_seconds(value: dev['expires_in'])
          unless oauth_token?(value: device_code) && user_code.is_a?(String) && user_code.ascii_only? && user_code.match?(/\A[!-~][ -~]*\z/) &&
                 https_uri?(value: dev['verification_uri']) && https_uri?(value: verify_uri) && interval && expires_in
            raise 'Invalid xAI OAuth device authorization response.'
          end

          deadline = [deadline, Process.clock_gettime(Process::CLOCK_MONOTONIC) + expires_in].min
          lifetime = poll_time_left(deadline: deadline).ceil

          puts "\n[*] xAI Grok OAuth -- Device Authorization (RFC 8628, public client, no secret)"
          puts '    xAI decides which scopes and models the approving account can access.'
          puts ''
          puts '    Step 1: In a browser (any device), open:'
          puts "            #{verify_uri}"
          puts "    Step 2: Confirm the code matches:  #{user_code}"
          puts '    Step 3: Approve access for "Grok CLI".'
          puts ''
          puts "    Waiting for approval (polling every #{interval}s, timeout #{lifetime}s)..."

          # -- Step 2: poll the token endpoint ---------------------------------
          data = nil
          loop do
            sleep [interval, poll_time_left(deadline: deadline)].min
            data = oauth_post(
              stage: 'device token', uri: token_uri, poll: true, timeout: poll_time_left(deadline: deadline),
              form: { grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code: device_code, client_id: client_id }
            )
            poll_time_left(deadline: deadline)
            case data['error']
            when nil
              break # success
            when 'authorization_pending'
              next
            when 'slow_down'
              interval += 5
              next
            when 'access_denied'
              raise 'xAI OAuth device flow: user denied the authorization request.'
            when 'expired_token'
              raise 'xAI OAuth device flow: device_code expired before approval; re-run enrollment.'
            end
          end

          persisted = store_oauth_grant(oauth: opts, data: data, enrollment: true, registration: registration, scope: scope, caller_state: caller_state)

          puts "\n[*] SUCCESS: xAI Grok OAuth bearer obtained via device_code grant."
          puts(persisted ? '    Credentials saved to the encrypted vault.' : '    Credentials available in this session only; encrypted vault persistence was unavailable.')
          puts '    No refresh token was issued; enroll again when this access token expires.' unless data.key?('refresh_token')
          puts ''

          data['access_token']
        end

        # Supported Method Parameters::
        # grok_ai_rest_call(
        #   token: 'required - grok_ai bearer token',
        #   http_method: 'optional HTTP method (defaults to GET)
        #   base_uri: 'optional base grok api URI (defaults to https://api.x.ai/v1)',
        #   rest_call: 'required rest call to make per the schema',
        #   params: 'optional params passed in the URI or HTTP Headers',
        #   http_body: 'optional HTTP body sent in HTTP methods that support it e.g. POST',
        #   timeout: 'optional timeout in seconds (defaults to 180; 5 attempts)',
        #   spinner: 'optional - display spinner (defaults to false)'
        # )
        private_class_method def self.grok_rest_call(opts = {})
          engine = PWN::AI::HttpRetry.provider_config(engine: :grok)
          raise 'ERROR: Grok Hash not found in PWN::Config::Env.  Run `pwn -Y default.yaml`, then `PWN::Config::Env` for usage.' if engine.nil?

          base_uri = real_config_value?(value: engine[:base_uri]) ? engine[:base_uri] : 'https://api.x.ai/v1'
          raise ArgumentError, 'Authenticated Grok requests require an absolute HTTPS base URL without embedded credentials or a fragment.' unless https_uri?(value: base_uri)

          # ------------------------------------------------------------------
          # Bearer resolution (all sourced from PWN::Config::Mgmt / pwn-vault via
          # PWN::Config::Env[:ai][:providers][:grok]). Priority order:
          #   1. oauth[:bearer_token]  -> if present and not expiring (JWT exp or expires_at).
          #   2. oauth[:refresh_token] -> silent refresh_token grant at auth.x.ai
          #                               (writes new bearer back into oauth hash).
          #   3. oauth device flow     -> only with explicit foreground enrollment
          #                               (oauth: true or oauth.enroll: true).
          #   4. engine[:key]          -> classic xAI API key.
          #   5. interactive prompt    -> last resort.
          # Placeholder strings ("optional - ..." / "required - ...") written by
          # PWN::Config::Mgmt.default_env are treated as UNSET.
          # ------------------------------------------------------------------
          oauth = PWN::AI::ProviderAuth.options(engine)
          interactive = PWN::AI::ProviderAuth.interactive?(opts) && !oauth[:non_interactive]
          token = configured_token(value: oauth[:bearer_token])
          raise ArgumentError, REGISTRATION_MISMATCH if token && oauth.key?(:grant_registration) && oauth[:grant_registration] != oauth_registration(oauth)

          token = nil if token && oauth_token_expiring?(token: token, expires_at: oauth[:expires_at])

          if token.nil? && real_config_value?(value: oauth[:refresh_token])
            begin
              token = renew_oauth_bearer(oauth: oauth)
            rescue OAuthError => e
              fallback = real_config_value?(value: engine[:key]) || (interactive && oauth[:enroll] == true)
              raise OAuthError, "#{e.message} #{REFRESH_GUIDANCE}", cause: nil unless fallback

              warn "[!] Grok OAuth refresh failed (#{e.message}); trying the configured fallback."
            end
          end

          if token.nil? && oauth[:enroll] == true
            raise ArgumentError, 'Grok OAuth enrollment requires an interactive terminal; configure credentials for noninteractive use.' unless interactive

            token = obtain_oauth_bearer_token(oauth)
          end

          token ||= configured_token(value: engine[:key])

          if token.nil? && interactive
            entered = PWN::Auth::Prompt.mask_password(
              prompt: 'Grok API Key (or run PWN::AI::Providers::Grok.obtain_oauth_bearer_token for device enrollment)'
            )
            token = configured_token(value: entered)
          end

          raise ArgumentError, 'Grok model listing requires credentials.' if token.nil? && opts[:rest_call] == 'models'
          return nil if token.nil?

          http_method = opts[:http_method].nil? ? :get : opts[:http_method].to_s.scrub.to_sym

          rest_call = opts[:rest_call].to_s.scrub
          params = opts[:params]
          headers = {
            content_type: 'application/json; charset=UTF-8',
            authorization: "Bearer #{token}"
          }
          extra_headers = opts[:headers] || opts[:extra_headers]
          headers.merge!(extra_headers) if extra_headers.is_a?(Hash) && !extra_headers.empty?

          http_body = opts[:http_body]
          http_body ||= {}

          timeout = PWN::AI::HttpRetry.timeout_s(opts)
          max_attempts = PWN::AI::HttpRetry.max_attempts(opts)

          spinner = opts[:spinner] || false

          browser_obj = PWN::HTTP::TransparentBrowser.open(browser_type: :rest)
          rest_client = browser_obj[:browser]::Request
          PWN::AI::Agent::ToolGuard.protect_http! if defined?(PWN::AI::Agent::ToolGuard)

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
                **CREDENTIAL_HTTP,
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
                  **CREDENTIAL_HTTP,
                  timeout: timeout
                )
              else
                response = rest_client.execute(
                  method: http_method,
                  url: "#{base_uri}/#{rest_call}",
                  headers: headers,
                  payload: http_body.to_json,
                  **CREDENTIAL_HTTP,
                  timeout: timeout
                )
              end
            else
              raise @@logger.error("Unsupported HTTP Method #{http_method} for #{self} Plugin")
            end

            response
          rescue RestClient::TooManyRequests => e
            retry_count += 1
            if retry_count >= max_attempts
              unless opts[:quiet]
                PWN::AI::HttpRetry.report_event(
                  label: 'grok', which_self: self, quiet: opts[:quiet],
                  http_method: http_method, rest_call: rest_call,
                  extra: '429 retries exhausted', error: e
                )
              end
              raise
            end
            sleep(PWN::AI::HttpRetry.retry_after_s(response: e.response, retry_count: retry_count) + rand(0.3..5.0))
            retry
          rescue RestClient::Exceptions::Timeout => e
            # Sidecar hops (judge / kind / plan) pass quiet:true and a short
            # timeout. Do not print ERROR: Timed out reading data from server:
            # — ReadTimeout is ExceptionWithResponse with a nil body.
            retry_count += 1
            unless opts[:quiet]
              PWN::AI::HttpRetry.report_event(
                label: 'grok', which_self: self, quiet: opts[:quiet],
                http_method: http_method, rest_call: rest_call,
                extra: "timeout=#{timeout}s attempt=#{retry_count}/#{max_attempts}", error: e
              )
            end
            retry if retry_count < max_attempts

            raise Timeout::Error, 'Grok model list request timed out.', cause: nil if http_method == :get && rest_call == 'models'
            raise e if Thread.current[:pwn_provider_attempt_owner] || Thread.current[:pwn_session_title]

            nil
          end
        rescue RestClient::ExceptionWithResponse => e
          if http_method == :get && rest_call == 'models'
            e.message = "Grok model list request failed (HTTP #{e.http_code})."
            raise
          end

          model_denied = e.http_code == 403 && http_method == :post && %w[chat/completions responses].include?(rest_call)
          raise AccessDenied.new(e.response).explain(effort: http_body[:reasoning_effort], model: http_body[:model]) if model_denied
          raise e if Thread.current[:pwn_provider_attempt_owner]

          # Keep the HTTP type/response and actionable provider diagnostics.
          e.message = "Grok HTTP #{e.http_code} (#{http_method.to_s.upcase} #{rest_call}): #{e.response&.body}"
          raise
        ensure
          PWN::Log::TTYSpinner.stop(spin: spin)
        end

        # Supported Method Parameters::
        # models = PWN::AI::Providers::Grok.get_models(non_interactive: true)

        public_class_method def self.get_models(opts = {})
          models = grok_rest_call(rest_call: 'models', non_interactive: opts[:non_interactive], timeout: opts[:timeout], quiet: opts[:quiet])

          JSON.parse(models, symbolize_names: true)[:data]
        rescue JSON::ParserError
          raise 'Invalid Grok model list response.', cause: nil
        end

        # Supported Method Parameters::
        # model = PWN::AI::Providers::Grok.get_model(name: 'required - model id')
        #
        # xAI prices are integer USD cents per 100 million tokens on the model
        # record itself (prompt/completion/cached). Zero means that component
        # is unpublished, not free.

        public_class_method def self.get_model(opts = {})
          name = opts[:name].to_s.strip
          raise 'ERROR: Model name is required' if name.empty?

          hop = PWN::AI::ModelCatalog.lookup_opts(opts)
          row = PWN::AI::ModelCatalog.parse_row(raw: grok_rest_call(hop.merge(rest_call: "models/#{URI.encode_www_form_component(name)}")))
          return row if PWN::AI::ModelCatalog.model_row?(row: row)
          return nil if opts[:fallback] == false

          listed = PWN::AI::ModelCatalog.parse_row(raw: grok_rest_call(hop.merge(rest_call: 'models')))
          PWN::AI::ModelCatalog.find_row(models: listed.is_a?(Hash) ? listed[:data] : listed, name: name)
        rescue StandardError => e
          raise e if name.empty?

          nil
        end

        private_class_method def self.hosted_responses(opts = {})
          input = Array(opts[:messages]).filter_map do |msg|
            next unless msg.is_a?(Hash)

            role = (msg[:role] || msg['role']).to_s
            content = msg[:content] || msg['content']
            next if content.to_s.empty?

            { role: role, content: content.to_s }
          end
          raw = grok_rest_call(
            http_method: :post,
            rest_call: 'responses',
            http_body: { model: opts[:model], input: input, tools: PWN::AI::ServerTools.wire(engine: :grok, names: opts[:names]), stream: false },
            timeout: opts[:timeout],
            spinner: opts[:spinner],
            quiet: opts[:quiet]
          )
          parsed = JSON.parse(raw.to_s, symbolize_names: true)
          raise 'Grok hosted response did not complete.' if parsed[:status] && parsed[:status] != 'completed'

          text = parsed[:output_text]
          unless text.is_a?(String) && !text.strip.empty?
            # The REST API returns public text in assistant message blocks. Search
            # calls, reasoning and other output items are not the operator's reply.
            text = Array(parsed[:output]).grep(Hash).filter_map do |item|
              next unless item[:type] == 'message' && item[:role] == 'assistant'
              next if item[:status] && item[:status] != 'completed'

              Array(item[:content]).grep(Hash).filter_map { |part| part[:text] if part[:type] == 'output_text' && part[:text].is_a?(String) }.join
            end.join
          end
          raise 'Grok returned no public assistant text for the hosted request.' if text.strip.empty?

          message = { role: 'assistant', content: text }
          { choices: [{ message: message }], assistant_message: message }
        end

        # Supported Method Parameters::
        # response = PWN::AI::Providers::Grok.chat_with_tools(
        #   messages: 'required - full OpenAI-format messages array (system/user/assistant/tool)',
        #   tools: 'optional - OpenAI tools array [{type:"function", function:{...}}]',
        #   tool_choice: 'optional - "auto" | "none" | "required" | {type:"function", function:{name:..}}',
        #   model: 'optional - overrides PWN::Config::Env[:ai][:providers][:grok][:model]',
        #   temp: 'optional - temperature (defaults to PWN::Config::Env[:ai][:providers][:grok][:temp] || 1)',
        #   timeout: 'optional - seconds (default 180)',
        #   spinner: 'optional - display spinner (default false)'
        # )
        #
        # Returns the raw chat/completions response Hash with :choices intact
        # (including :message[:tool_calls]) — used by PWN::AI::Agent::Loop.
        # xAI's API is OpenAI-compatible for tool calling, so the request and
        # response shapes are identical to PWN::AI::Providers::OpenAI.chat_with_tools.

        public_class_method def self.chat_with_tools(opts = {})
          engine   = PWN::AI::HttpRetry.provider_config(engine: :grok)
          messages = opts[:messages]
          raise 'ERROR: messages array is required' if messages.nil? || messages.empty?

          # xAI rejects Hash function.arguments / Hash content (422 map → string).
          messages = PWN::AI::Agent::Loop.openai_wire_messages(messages: messages) if defined?(PWN::AI::Agent::Loop) && PWN::AI::Agent::Loop.respond_to?(:openai_wire_messages)

          model = opts[:model] ||= engine[:model]
          raise 'ERROR: Model is required.  Call #get_models method for details' if model.nil?

          temp = opts[:temp].to_f
          temp = engine[:temp].to_f.nonzero? || 1 if temp.zero?

          spinner = opts[:spinner]
          timeout = opts[:timeout]

          conv_id = nil
          if defined?(PWN::AI::Agent::PromptCache) &&
             PWN::AI::Agent::PromptCache.enabled?(engine: :grok)
            sys = Array(messages).find do |m|
              next false unless m.is_a?(Hash)

              %w[system developer].include?((m[:role] || m['role']).to_s)
            end
            conv_id = PWN::AI::Agent::PromptCache.cache_key(
              text: sys ? (sys[:content] || sys['content']).to_s : ''
            )
            messages = PWN::AI::Agent::PromptCache.openai_messages(messages: messages)
          end

          http_body = {
            model: model,
            messages: messages,
            temperature: temp,
            stream: false
          }
          http_body[:tools]       = opts[:tools]       if opts[:tools] && !opts[:tools].empty?
          http_body[:tool_choice] = opts[:tool_choice] if opts[:tool_choice]
          effort = wire_reasoning_effort(model: model, effort: opts[:reasoning_effort])
          http_body[:reasoning_effort] = effort if effort
          hosted = Array(opts[:server_tools]).map(&:to_s).reject(&:empty?)
          if hosted.any?
            raise ArgumentError, 'xAI hosted tools use the Responses API and are not mixed into chat/completions client tools' if opts[:tools] && !opts[:tools].empty?

            return hosted_responses(model: model, messages: messages, names: hosted, timeout: timeout, spinner: spinner, quiet: opts[:quiet])
          end

          response = grok_rest_call(
            http_method: :post,
            rest_call: 'chat/completions',
            http_body: http_body,
            timeout: timeout,
            spinner: spinner,
            quiet: opts[:quiet],
            headers: (conv_id ? { 'x-grok-conv-id' => conv_id } : nil)
          )
          return nil if response.nil?

          json_resp = JSON.parse(response, symbolize_names: true)
          json_resp[:assistant_message] = json_resp.dig(:choices, 0, :message)
          msg = json_resp[:assistant_message]
          if msg.is_a?(Hash)
            thinking = msg[:thinking].to_s
            thinking = msg[:reasoning_content].to_s if thinking.empty?
            msg = msg.merge(thinking: thinking) unless thinking.strip.empty?
            json_resp[:assistant_message] = msg
            json_resp[:choices][0][:message] = msg if json_resp.dig(:choices, 0).is_a?(Hash)
          end
          json_resp
        rescue StandardError => e
          raise e
        end

        # Supported Method Parameters::
        # response = PWN::AI::Providers::Grok.chat(
        #   request: 'required - message to Grok'
        #   model: 'optional - model to use for text generation (defaults to PWN::Config::Env[:ai][:providers][:grok][:model])',
        #   temp: 'optional - creative response float (deafults to PWN::Config::Env[:ai][:providers][:grok][:temp])',
        #   system_role_content: 'optional - context to set up the model behavior for conversation (Default: PWN::Config::Env[:ai][:providers][:grok][:system_role_content])',
        #   response_history: 'optional - pass response back in to have a conversation',
        #   speak_answer: 'optional speak answer using PWN::Comms::Voice.text_to_speech (Default: nil)',
        #   timeout: 'optional timeout in seconds (defaults to 900)',
        #   spinner: 'optional - display spinner (defaults to false)'
        # )

        public_class_method def self.chat(opts = {})
          engine = PWN::AI::HttpRetry.provider_config(engine: :grok)
          request = opts[:request]
          max_prompt_length = engine[:max_prompt_length] ||= 256_000
          request_trunc_idx = ((max_prompt_length - 1) / 3.36).floor
          request = request[0..request_trunc_idx]

          model = opts[:model] ||= engine[:model]
          raise 'ERROR: Model is required.  Call #get_models method for details' if model.nil?

          temp = opts[:temp].to_f ||= engine[:temp].to_f
          temp = 1 if temp.zero?

          rest_call = 'chat/completions'

          response_history = opts[:response_history]

          max_tokens = response_history[:usage][:total_tokens] unless response_history.nil?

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
          choices_len = response_history[:choices].length

          http_body = {
            model: model,
            messages: [system_role],
            temperature: temp,
            stream: false
          }
          effort = wire_reasoning_effort(model: model, effort: opts[:reasoning_effort])
          http_body[:reasoning_effort] = effort if effort

          if response_history[:choices].length > 1
            response_history[:choices][1..-1].each do |message|
              http_body[:messages].push(message)
            end
          end

          http_body[:messages].push(user_role)

          timeout = opts[:timeout]
          spinner = opts[:spinner]

          response = grok_rest_call(
            http_method: :post,
            rest_call: rest_call,
            http_body: http_body,
            timeout: timeout,
            spinner: spinner,
            quiet: opts[:quiet]
          )
          return nil if response.nil? || response.to_s.strip.empty?

          json_resp = JSON.parse(response, symbolize_names: true)
          assistant_resp = json_resp[:choices].first[:message]
          json_resp[:choices] = http_body[:messages]
          json_resp[:choices].push(assistant_resp)

          speak_answer = true if opts[:speak_answer]

          if speak_answer
            answer = assistant_resp[:content]
            text_path = "/tmp/#{SecureRandom.hex}.pwn_voice"
            # answer = json_resp[:choices].last[:text]
            # answer = json_resp[:choices].last[:content] if gpt
            File.write(text_path, answer)
            PWN::Comms::Voice.text_to_speech(text_path: text_path)
            File.unlink(text_path)
          end

          json_resp
        rescue StandardError => e
          raise e
        end

        # grok-4.5 and later reject reasoning_effort none. Map it to the lowest
        # documented level; omit it when the model has no effort menu.
        private_class_method def self.reasoning_efforts(opts = {})
          model = opts[:model].to_s
          efforts = if %w[grok-4.6 grok-4.7].include?(model)
                      %w[low medium high xhigh]
                    elsif model == 'grok-4.5'
                      %w[low medium high]
                    elsif %w[grok-3-mini grok-3-mini-fast].include?(model)
                      %w[low high]
                    else
                      []
                    end
          { efforts: efforts }
        end

        private_class_method def self.wire_reasoning_effort(opts = {})
          effort = opts[:effort].to_s
          return nil if effort.empty?

          known = reasoning_efforts(model: opts[:model])[:efforts]
          return known.first if effort == 'none' && known.any? && !known.include?('none')
          return nil if effort == 'none'

          effort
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
          # Renew the supplied token using the configured client and endpoint. Append ; nil in a console to suppress the returned bearer.
          #{self}.refresh_oauth_bearer_token(
            refresh_token: 'required - xAI OAuth refresh_token',
            client_id: 'optional - override the configured client ID (default: public Grok-CLI client)',
            token_uri: 'optional - override the configured HTTPS token endpoint (default: https://auth.x.ai/oauth2/token)'
          )

          # Enroll using ai.grok.oauth settings, overriding individual options as needed. Append ; nil in a console to suppress the returned bearer.
          #{self}.obtain_oauth_bearer_token(
            client_id: 'optional - xAI OAuth Client ID (defaults to public Grok-CLI client)',
            scope: 'optional - space-delimited scopes (defaults to XAI_OAUTH_SCOPE)',
            timeout: 'optional - total enrollment budget in seconds, including HTTP requests (default 300)',
            non_interactive: 'optional - true in the call or configuration refuses device enrollment before HTTP',
            token_uri: 'optional - HTTPS token endpoint; defaults to https://auth.x.ai/oauth2/token'
          )

          # List available models using a cached bearer, a refresh grant, explicit device enrollment, or an API key.
          #{self}.get_models(
            non_interactive: 'optional - never prompt for credentials or start device enrollment',
            timeout: 'optional - catalog request timeout in seconds',
            quiet: 'optional - use one catalog attempt without retry notices'
          )

          # Return one model record, including published token prices when the provider sends them.
          #{self}.get_model(
            name: 'required - model id',
            timeout: 'optional - seconds (default 15)',
            fallback: 'optional - false skips the full catalog when the direct route misses'
          )

          # Run chat with tools and return its result
          #{self}.chat_with_tools(
            messages: 'required - full OpenAI-format messages array (system/user/assistant/tool)',
            tools: 'optional - OpenAI tools array [{type:function, function:{...}}]',
            tool_choice: 'optional - auto | none | required | {type:function, function:{name:..}}',
            model: 'optional - overrides PWN::Config::Env[:ai][:providers][:grok][:model]',
            temp: 'optional - temperature (defaults to PWN::Config::Env[:ai][:providers][:grok][:temp] || 1)',
            timeout: 'optional - seconds (default 180)',
            spinner: 'optional - display spinner (default false)',
            quiet: 'optional - quiet value consumed by #chat_with_tools',
            reasoning_effort: 'optional - Grok reasoning effort; none is omitted or mapped to the lowest supported level',
            server_tools: 'optional - hosted tool names such as web_search; sent on the Responses API only when client tools are omitted'
          )

          # Run chat and return its result
          #{self}.chat(
            request: 'required - message to Grok',
            model: 'optional - model to use for text generation (defaults to PWN::Config::Env[:ai][:providers][:grok][:model])',
            temp: 'optional - creative response float (deafults to PWN::Config::Env[:ai][:providers][:grok][:temp])',
            system_role_content: 'optional - context to set up the model behavior for conversation (Default: PWN::Config::Env[:ai][:providers][:grok][:system_role_content])',
            response_history: 'optional - pass response back in to have a conversation',
            speak_answer: 'optional - optional speak answer using PWN::Comms::Voice.text_to_speech (Default: nil)',
            timeout: 'optional - optional timeout in seconds (defaults to 900)',
            spinner: 'optional - display spinner (defaults to false)',
            quiet: 'optional - quiet value consumed by #chat',
            reasoning_effort: 'optional - Grok reasoning effort; none is omitted or mapped to the lowest supported level'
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
