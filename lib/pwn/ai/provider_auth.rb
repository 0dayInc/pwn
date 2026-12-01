# frozen_string_literal: true

module PWN
  module AI
    # Shared operator-consent rules. The grant protocol belongs to each engine.
    module ProviderAuth
      GEMINI_GRANT_FIELDS = %i[client_id client_secret quota_project refresh_token bearer_token expires_at].freeze
      private_constant :GEMINI_GRANT_FIELDS

      public_class_method def self.options(opts = {})
        case (oauth = opts[:oauth])
        when Hash then oauth
        when true then { enroll: true }
        when false, nil then {}
        else raise ArgumentError, 'oauth must be a mapping or a boolean'
        end
      end

      public_class_method def self.interactive?(opts = {})
        return false if opts[:non_interactive] || Thread.current[:pwn_solve_tools] || Thread.current[:pwn_session_title]

        ENV['PWN_NONINTERACTIVE'].to_s.empty? && $stdin.tty? && $stdout.tty?
      end

      # A local description, never an authenticated probe or permission to enroll.
      public_class_method def self.status(opts = {})
        engine = opts.fetch(:engine)
        config = opts.fetch(:config)
        oauth = options(config)
        key = configured?(value: config[:key])
        enrollment = oauth[:enroll] == true
        if engine == :ollama
          return :unsupported if enrollment || oauth.except(:enroll).values.any? { |v| configured?(value: v) }
          return :key if key

          # A self-hosted server may be remote and still need no credentials.
          return config[:base_uri].to_s.strip.match?(%r{\Ahttps://ollama\.com(?::443)?(?:/|\z)}i) ? :missing : :local
        end
        if engine == :anthropic
          return :oauth if configured?(value: oauth[:platform_access_token])
          return :unsupported if enrollment || (!key && oauth.except(:enroll).values.any? { |v| configured?(value: v) })
        else
          grant = %i[gemini openwebui].include?(engine) ? :catalog_oauth : :oauth
          return grant if engine != :openwebui && configured?(value: oauth[:refresh_token])

          if configured?(value: oauth[:bearer_token])
            return :expired if oauth[:expires_at] && oauth[:expires_at].to_i <= Time.now.to_i

            return grant
          end
          return :enrollment if enrollment
        end
        key ? :key : :missing
      end

      private_class_method def self.configured?(opts = {})
        value = opts[:value]
        value.is_a?(String) && !value.strip.empty? && !value.strip.match?(/\A(?:optional|required)\b|REDACTED|\A<{3}.*>{3}\z/i)
      end

      # Keep a completed grant even if the existing vault cannot be updated.
      # Never merge the request or the provider response wholesale into the vault.
      public_class_method def self.store(opts = {})
        engine = opts.fetch(:engine)
        fields = case engine
                 when :gemini then %i[bearer_token refresh_token expires_at]
                 when :openwebui then %i[bearer_token expires_at gateway_uri]
                 else raise ArgumentError, 'Unsupported grant store'
                 end
        tokens = opts.fetch(:tokens).slice(*fields).compact
        raise ArgumentError, 'Missing bearer token' unless tokens[:bearer_token].is_a?(String) && !tokens[:bearer_token].strip.empty?

        tokens.delete(:refresh_token) if tokens[:refresh_token].to_s.strip.empty?
        caller_oauth = opts.fetch(:oauth)
        prior = caller_oauth.slice(*GEMINI_GRANT_FIELDS) if engine == :gemini
        env = defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash) ? PWN::Config::Env : {}
        store_session(engine: engine, provider: env.dig(:ai, :providers, engine) || env.dig(:ai, engine), prior: prior, tokens: tokens)
        caller_oauth.merge!(tokens)
        persist(engine: engine, tokens: tokens, prior: prior, driver: env[:driver_opts] || {})
      end

      # A Google grant belongs to its Desktop registration. A different or newer
      # grant must survive a late response, including in the encrypted vault.
      private_class_method def self.grant_destination?(opts = {})
        prior = opts[:prior]
        return true unless prior # Gateway sessions carry their own verified gateway URI.

        target = opts[:target]
        return false unless target.is_a?(Hash) && %i[client_id client_secret].all? { |key| configured?(value: prior[key]) }

        GEMINI_GRANT_FIELDS.all? { |key| target[key] == prior[key] }
      end

      private_class_method def self.store_session(opts = {})
        engine = opts.fetch(:engine)
        provider = opts[:provider]
        runtime = Thread.current[:pwn_request_runtime]
        config = runtime ? runtime.provider_config(engine) : provider
        return unless config.is_a?(Hash)

        live = options(config)
        return unless grant_destination?(prior: opts[:prior], target: live)

        if runtime
          runtime.update_provider_oauth(engine, live.merge(opts.fetch(:tokens)))
          sync_gemini_renewal(opts.merge(scoped: config)) if engine == :gemini
        else
          provider[:oauth] = live.merge(opts.fetch(:tokens))
        end
      end

      # A refresh can invalidate the console's copy. Update only an existing copy
      # of the very same grant; never introduce request credentials into another login.
      private_class_method def self.sync_gemini_renewal(opts = {})
        provider = opts[:provider]
        return unless provider.is_a?(Hash) && provider[:base_uri] == opts.fetch(:scoped)[:base_uri]

        prior = opts.fetch(:prior)
        live = provider[:oauth]
        return unless configured?(value: prior[:refresh_token]) && grant_destination?(prior: prior, target: live)

        live.merge!(opts.fetch(:tokens))
      end

      private_class_method def self.persist(opts = {})
        engine = opts.fetch(:engine)
        driver = opts.fetch(:driver)
        path = driver[:pwn_env_path] || File.join(Dir.home, '.pwn', 'pwn.yaml')
        unless File.file?(path)
          warn "[#{engine}] OAuth grant is session-only: no existing vault."
          return false
        end

        PWN::Vault.update(file: path, decryptor_file: driver[:pwn_dec_path]) do |document|
          document[:ai] ||= {}
          document[:ai][:providers] ||= {}
          provider = document[:ai][:providers][engine] ||= {}
          live = options(provider)
          unless grant_destination?(prior: opts[:prior], target: live)
            warn "[#{engine}] OAuth grant is session-only: the selected vault has a different registration or prior grant."
            return false
          end
          provider[:oauth] = live.merge(opts.fetch(:tokens))
        end
        true
      rescue StandardError => e
        warn "[#{engine}] OAuth grant is in memory; vault update not confirmed (#{e.class})."
        false
      end

      public_class_method def self.authors
        "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
      end

      public_class_method def self.help
        puts "USAGE:
          # Interpret a provider's OAuth setting without treating text as consent.
          #{self}.options(oauth: 'optional - boolean or a mapping from the provider configuration')

          # Check whether an operator can complete an interactive grant.
          #{self}.interactive?(non_interactive: 'optional - set true to forbid consent prompts even on a terminal')

          # Describe the selected credentials without prompting or contacting a provider.
          #{self}.status(
            engine: 'required - symbol naming a supported provider',
            config: 'required - settings for that provider from the configuration'
          )

          # Record a completed grant; true means the encrypted vault was updated.
          #{self}.store(
            engine: 'required - provider symbol, either gemini or openwebui',
            oauth: 'required - mutable provider settings used for this grant; for Gemini include its Desktop registration and prior grant',
            tokens: 'required - verified grant fields returned by the provider adapter'
          )

          # List the module authors.
          #{self}.authors
        "
      end
    end
  end
end
