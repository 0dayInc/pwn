# frozen_string_literal: true

require 'monitor'

module PWN
  module AI
    # Shared operator-consent rules. The grant protocol belongs to each engine.
    module ProviderAuth
      GEMINI_GRANT_FIELDS = %i[client_id client_secret quota_project refresh_token bearer_token expires_at].freeze
      LOCK_GUARD = Mutex.new
      private_constant :GEMINI_GRANT_FIELDS, :LOCK_GUARD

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
          # The console's own copy of a gateway session outlives this request.
          provider[:oauth] = options(provider).merge(opts.fetch(:tokens)) if engine == :openwebui && provider.is_a?(Hash) && options(provider)[:gateway_uri] == live[:gateway_uri]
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

      # Supported Method Parameters::
      # result = PWN::AI::ProviderAuth.refresh_lock(engine: 'required - provider symbol') { ... }
      #
      # One token refresh at a time per engine in this process. A refresh token
      # is single-use at most providers: two threads refreshing the same grant
      # at once leave one of them holding a rotated token and an HTTP 400.
      # Re-entrant for the thread that holds it.

      public_class_method def self.refresh_lock(opts = {})
        engine = opts.fetch(:engine).to_sym
        monitor = LOCK_GUARD.synchronize { refresh_locks[engine] ||= Monitor.new }
        monitor.enter
        begin
          yield
        ensure
          monitor.exit
        end
      end

      private_class_method def self.refresh_locks
        @refresh_locks ||= {}
      end

      # [path, engine] => mtime of the vault at the last read or write.
      private_class_method def self.vault_seen
        @vault_seen ||= {}
      end

      # Supported Method Parameters::
      # copy = PWN::AI::ProviderAuth.vault_oauth(
      #   engine: 'required - provider symbol',
      #   force: 'optional - read even when the vault has not changed since the last look'
      # )
      # => nil | { oauth: Hash, mtime: Time }
      #
      # The encrypted vault's copy of a provider's OAuth mapping, read without
      # prompting (sidecar decryptor or PWN_DECRYPTOR_KEY/IV only; a hardware
      # vault is never touched here). Another pwn process that refreshed the
      # same grant wrote its rotated tokens there. Only the vault this process
      # loaded (driver_opts.pwn_env_path) is read. nil when there is nothing
      # new to read: no loaded vault, unreadable, or unchanged since the last look.

      public_class_method def self.vault_oauth(opts = {})
        engine = opts.fetch(:engine).to_sym
        path, decryptor = loaded_vault_paths
        return nil unless path && File.file?(path) && !PWN::Vault.hardware_encrypted?(file: path)

        mtime = File.mtime(path)
        key = [path, engine]
        return nil if !opts[:force] && vault_seen[key] == mtime

        access = PWN::Vault.access_options(file: path, decryptor_file: decryptor)
        document = PWN::Vault.dump(file: path, **access)
        vault_seen[key] = mtime
        oauth = document.dig(:ai, :providers, engine, :oauth) if document.is_a?(Hash)
        oauth = document.dig(:ai, engine, :oauth) if document.is_a?(Hash) && !oauth.is_a?(Hash)
        oauth.is_a?(Hash) ? { oauth: oauth, mtime: mtime } : nil
      rescue StandardError
        nil
      end

      # Supported Method Parameters::
      # PWN::AI::ProviderAuth.vault_seen!(engine: 'required - provider symbol')
      #
      # Record the vault as read after this process wrote it, so its own
      # write is not decrypted again on the next renewal.

      public_class_method def self.vault_seen!(opts = {})
        engine = opts.fetch(:engine).to_sym
        path, = loaded_vault_paths
        return false unless path && File.file?(path)

        vault_seen[[path, engine]] = File.mtime(path)
        true
      rescue StandardError
        false
      end

      # [pwn_env_path, pwn_dec_path] of the vault this process loaded, or nil:
      # a process without driver options (specs, scripts) has no vault to read.
      private_class_method def self.loaded_vault_paths
        driver = defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash) ? PWN::Config::Env[:driver_opts] : nil
        return nil unless driver.is_a?(Hash)

        path = driver[:pwn_env_path].to_s.strip
        return nil if path.empty?

        decryptor = driver[:pwn_dec_path].to_s.strip
        [path, decryptor.empty? ? nil : decryptor]
      end

      # Supported Method Parameters::
      # grant = PWN::AI::ProviderAuth.fresher_grant(
      #   current: 'required - the OAuth mapping about to be refreshed',
      #   candidates: 'required - Array of other copies of the same grant (live configuration, vault)',
      #   same_grant: 'required - lambda(candidate) -> true when the candidate belongs to the same registration',
      #   usable: 'required - lambda(candidate) -> true when its bearer is not expiring'
      # )
      # => nil | { oauth: Hash, usable: true | false }
      #
      # The newest copy of a grant that is not the current one: a copy whose
      # bearer is still usable wins outright; otherwise a copy with a newer
      # expiry and a different refresh token (another holder already rotated
      # it) is the token to refresh with. Newness is the stored expires_at.

      public_class_method def self.fresher_grant(opts = {})
        current = opts.fetch(:current)
        same_grant = opts.fetch(:same_grant)
        usable = opts.fetch(:usable)
        rows = Array(opts[:candidates]).grep(Hash).reject { |row| row.equal?(current) }
        rows = rows.select { |row| same_grant.call(row) && %i[bearer_token refresh_token].any? { |field| configured?(value: row[field]) } }
        return nil if rows.empty?

        ready = rows.select { |row| usable.call(row) }.max_by { |row| row[:expires_at].to_i }
        return { oauth: ready, usable: true } if ready

        newer = rows.select { |row| row[:expires_at].to_i > current[:expires_at].to_i && configured?(value: row[:refresh_token]) && row[:refresh_token] != current[:refresh_token] }
        newest = newer.max_by { |row| row[:expires_at].to_i }
        newest ? { oauth: newest, usable: false } : nil
      rescue StandardError
        nil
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

          # Run a block as the only token refresh for this engine in the process (re-entrant per thread).
          #{self}.refresh_lock(engine: 'required - provider symbol') { ... }

          # Read the vault's copy of a provider OAuth mapping without prompting; nil when unchanged, unreadable or hardware-protected.
          copy = #{self}.vault_oauth(
            engine: 'required - provider symbol',
            force: 'optional - read even when the vault has not changed since the last look'
          )

          # Mark the vault as read after this process wrote it.
          #{self}.vault_seen!(engine: 'required - provider symbol')

          # Pick the newest other copy of a grant: usable bearer first, else a newer rotated refresh token.
          grant = #{self}.fresher_grant(
            current: 'required - the OAuth mapping about to be refreshed',
            candidates: 'required - Array of other copies of the same grant (live configuration, vault)',
            same_grant: 'required - lambda(candidate) -> true when the candidate belongs to the same registration',
            usable: 'required - lambda(candidate) -> true when its bearer is not expiring'
          )

          # List the module authors.
          #{self}.authors
        "
      end
    end
  end
end
