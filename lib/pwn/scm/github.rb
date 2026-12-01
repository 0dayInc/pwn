# frozen_string_literal: true

require 'json'
require 'open3'
require 'shellwords'

module PWN
  module SCM
    # This plugin is used for interacting w/ Github's REST API using
    # the 'rest' browser type of PWN::HTTP::TransparentBrowser.
    #
    # Credentials are sourced from PWN::Config::Env.dig(:scm, :github):
    #   plugins:
    #     github:
    #       username: your-gh-login
    #       personal_access_token: ghp_xxxxxxxxxxxxxxxxxxxx
    #
    # A PAT with `repo` + `workflow` scopes is sufficient for every method
    # here AND for the `gh` CLI (exported as GH_TOKEN by #{self}.gh).
    module Github
      @@logger = PWN::Log::PWNLogger.create

      # Resolve the Personal Access Token: explicit opt → PWN::Config::Env → GH_TOKEN/GITHUB_TOKEN.
      private_class_method def self.resolve_token(opts = {})
        opts[:token] ||
          opts[:personal_access_token] ||
          PWN::Config::Env.dig(:scm, :github, :personal_access_token) ||
          ENV.fetch('GH_TOKEN', nil) ||
          ENV.fetch('GITHUB_TOKEN', nil)
      end

      # Resolve the default GitHub username / owner.
      private_class_method def self.resolve_username(opts = {})
        opts[:username] ||
          opts[:owner] ||
          PWN::Config::Env.dig(:scm, :github, :username) ||
          ENV.fetch('GH_USER', nil)
      end

      # Supported Method Parameters::
      # github_rest_call(
      #   http_method: 'optional HTTP method (defaults to GET)
      #   rest_call: 'required rest call to make per the schema',
      #   params: 'optional params passed in the URI or HTTP Headers',
      #   http_body: 'optional HTTP body sent in HTTP methods that support it e.g. POST',
      #   token: 'optional - PAT (default PWN::Config::Env.dig(:scm, :github)[:personal_access_token])',
      #   raw: 'optional - return raw RestClient::Response instead of parsed JSON (default false)'
      # )

      private_class_method def self.github_rest_call(opts = {})
        http_method = if opts[:http_method].nil?
                        :get
                      else
                        opts[:http_method].to_s.scrub.to_sym
                      end
        rest_call = opts[:rest_call].to_s.scrub
        params = opts[:params]
        http_body = opts[:http_body]
        http_body = http_body.to_json if http_body.is_a?(Hash) || http_body.is_a?(Array)
        token = resolve_token(opts)
        raw = opts[:raw]
        base_api_uri = 'https://api.github.com'

        headers = {
          content_type: 'application/json; charset=UTF-8',
          accept: 'application/vnd.github+json',
          x_github_api_version: '2022-11-28'
        }
        headers[:authorization] = "Bearer #{token}" if token
        headers[:params] = params if params

        browser_obj = PWN::HTTP::TransparentBrowser.open(browser_type: :rest)
        rest_client = browser_obj[:browser]::Request

        response = rest_client.execute(
          method: http_method,
          url: "#{base_api_uri}/#{rest_call}",
          headers: headers,
          payload: http_body,
          verify_ssl: true
        )

        return response if raw
        return {} if response.code == 204

        JSON.parse(response.body, symbolize_names: true)
      rescue RestClient::Forbidden, RestClient::Unauthorized => e
        @@logger.error("GitHub #{e.class}: #{e.response&.body}")
        raise e
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # response_json = PWN::SCM::Github.download_all_gists(
      #   username: 'optional - username of gists to backup (default PWN::Config::Env.dig(:scm, :github)[:username])',
      #   target_dir: 'required - target directory to save respective gists'
      # )

      public_class_method def self.download_all_gists(opts = {})
        username = resolve_username(opts).to_s.scrub
        target_dir = opts[:target_dir].to_s.scrub

        raise "ERROR: #{target_dir} Does Not Exist." unless Dir.exist?(target_dir)

        page = 1
        response_json = [{}]
        while response_json.any?
          response_json = github_rest_call(
            rest_call: "users/#{username}/gists",
            params: { page: page }
          )

          Dir.chdir(target_dir)
          response_json.each do |gist_hash|
            clone_dir = gist_hash[:id]
            clone_uri = gist_hash[:git_pull_url]
            next if Dir.exist?(clone_dir)

            print "Cloning: #{clone_uri}..."
            system('git', 'clone', clone_uri)
            puts 'complete.'
          end

          page += 1
        end

        response_json
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # runs = PWN::SCM::Github.workflow_runs(
      #   owner: 'required - repo owner (default PWN::Config::Env.dig(:scm, :github)[:username])',
      #   repo: 'required - repo name',
      #   workflow: 'optional - workflow file name or id (e.g. install-matrix.yml). Omit for all runs.',
      #   params: 'optional - {branch:, status:, per_page:, page:}'
      # )

      public_class_method def self.workflow_runs(opts = {})
        owner = resolve_username(opts)
        repo = opts[:repo]
        workflow = opts[:workflow]
        params = opts[:params] || { per_page: 30 }

        rest_call = if workflow
                      "repos/#{owner}/#{repo}/actions/workflows/#{workflow}/runs"
                    else
                      "repos/#{owner}/#{repo}/actions/runs"
                    end

        github_rest_call(rest_call: rest_call, params: params, token: opts[:token])
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # jobs = PWN::SCM::Github.workflow_run_jobs(
      #   owner: 'required - repo owner (default PWN::Config::Env.dig(:scm, :github)[:username])',
      #   repo: 'required - repo name',
      #   run_id: 'required - workflow run id'
      # )

      public_class_method def self.workflow_run_jobs(opts = {})
        owner = resolve_username(opts)
        repo = opts[:repo]
        run_id = opts[:run_id]

        github_rest_call(
          rest_call: "repos/#{owner}/#{repo}/actions/runs/#{run_id}/jobs",
          params: opts[:params],
          token: opts[:token]
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # log_text = PWN::SCM::Github.job_log(
      #   owner: 'required - repo owner (default PWN::Config::Env.dig(:scm, :github)[:username])',
      #   repo: 'required - repo name',
      #   job_id: 'required - job id from workflow_run_jobs'
      # )
      # NOTE: log download REQUIRES an authenticated token — unauthenticated 403s.

      public_class_method def self.job_log(opts = {})
        owner = resolve_username(opts)
        repo = opts[:repo]
        job_id = opts[:job_id]

        github_rest_call(
          rest_call: "repos/#{owner}/#{repo}/actions/jobs/#{job_id}/logs",
          token: opts[:token],
          raw: true
        ).body
      rescue StandardError => e
        raise e
      end

      # Open a GitHub pull request that carries finding remediations and optional SARIF.

      public_class_method def self.open_fix_pr(opts = {})
        owner = resolve_username(opts)
        repo = opts[:repo].to_s
        title = opts[:title].to_s
        head = opts[:head].to_s
        raise ArgumentError, 'repo is required' if repo.empty?
        raise ArgumentError, 'title is required' if title.empty?
        raise ArgumentError, 'head is required' if head.empty?

        body = opts[:body].to_s
        sarif = opts[:sarif_path].to_s
        body = "#{body}\n\nSARIF: #{sarif}" unless sarif.empty?
        payload = api(
          path: "repos/#{owner}/#{repo}/pulls",
          method: :post,
          token: opts[:token],
          body: {
            title: title,
            body: body,
            head: head,
            base: (opts[:base] || 'main').to_s
          }
        )
        {
          number: payload['number'] || payload[:number],
          html_url: payload['html_url'] || payload[:html_url],
          sarif_path: sarif.empty? ? nil : sarif
        }
      end

      # Supported Method Parameters::
      # response = PWN::SCM::Github.api(
      #   path: 'required - REST path relative to https://api.github.com (e.g. "repos/0dayinc/pwn/releases/latest")',
      #   method: 'optional - :get|:post|:put|:patch|:delete (default :get)',
      #   params: 'optional - query params Hash',
      #   body: 'optional - request body Hash/Array/String for POST/PUT/PATCH',
      #   token: 'optional - PAT (default PWN::Config::Env.dig(:scm, :github)[:personal_access_token])',
      #   raw: 'optional - return raw RestClient::Response instead of parsed JSON (default false)'
      # )
      # Generic in-process escape hatch for any GitHub REST endpoint not yet
      # wrapped by a named method - parity with `gh api <path>` without needing
      # the gh binary.

      public_class_method def self.api(opts = {})
        github_rest_call(
          http_method: opts[:method] || :get,
          rest_call: opts[:path].to_s.delete_prefix('/'),
          params: opts[:params],
          http_body: opts[:body],
          token: opts[:token],
          raw: opts[:raw]
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # PWN::SCM::Github.gh(
      #   cmd: 'required - argv Array or shellword-quoted subcommand string; no shell expansion',
      #   token: 'optional - PAT (default PWN::Config::Env.dig(:scm, :github)[:personal_access_token])'
      # )
      # Thin wrapper around the `gh` CLI with GH_TOKEN injected from PWN::Config::Env so
      # `gh auth login` is never required.

      public_class_method def self.gh(opts = {})
        cmd = opts[:cmd]
        argv = cmd.is_a?(Array) ? cmd : Shellwords.split(cmd.to_s)
        raise ArgumentError, 'cmd must contain a gh subcommand and string arguments' if argv.empty? || !argv.all?(String)

        gh_bin = ENV['PATH'].to_s.split(File::PATH_SEPARATOR)
                            .map { |d| File.join(d, 'gh') }
                            .find { |f| File.file?(f) && File.executable?(f) }
        # Run api and return its result
        raise "ERROR: gh CLI not found on PATH - use #{self}.api(path:) instead, or install gh (https://cli.github.com)" unless gh_bin

        token = resolve_token(opts)
        raise 'ERROR: no GitHub token - set scm.github.personal_access_token in ~/.pwn/pwn.yaml' unless token

        env = { 'GH_TOKEN' => token, 'GH_PROMPT_DISABLED' => '1', 'NO_COLOR' => '1' }
        stdout, stderr, status = Open3.capture3(env, [gh_bin, gh_bin], *argv)
        { stdout: stdout, stderr: stderr, exit: status.exitstatus }
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # browser_obj = PWN::SCM::Github.open(
      #   browser_type: 'optional - :firefox|:chrome|:ie|:headless (Defaults to :firefox)',
      #   proxy: 'optional - scheme://proxy_host:port || tor'
      # )

      public_class_method def self.open(opts = {})
        browser_obj = PWN::HTTP::TransparentBrowser.open(opts.dup)

        browser = browser_obj[:browser]
        browser.goto('https://github.com')

        browser_obj
      rescue StandardError => e
        begin
          if browser_obj
            # Teardown independently: a driver failure must not strand Tor.
            begin
              PWN::HTTP::TransparentBrowser.close(browser_obj: browser_obj.reject { |key| key == :tor_obj })
            ensure
              PWN::HTTP::TransparentBrowser.close(browser_obj: { tor_obj: browser_obj[:tor_obj] }) if browser_obj[:tor_obj]
            end
          end
        rescue StandardError => cleanup_error
          warn "Browser cleanup failed (#{cleanup_error.class}); preserving the navigation error"
        end
        raise e
      end

      # Supported Method Parameters::
      # browser_obj = PWN::SCM::Github.login(
      #   browser_obj: 'required - browser_obj returned from #open method',
      #   username: 'required - username',
      #   password: 'optional - passwd (will prompt if blank)',
      #   mfa: 'optional - MFA / TOTP token string, or true to prompt (defaults to false)',
      #   mfa_token: 'optional - MFA / TOTP token used to reach a post-authenticated state',
      #   yubikey: 'optional - Hash selecting an exact OATH account (required :account and literal :confirm true); optional :serial exact decimal String, :reader or :device_path nonempty control-free String, :connection native exchange object, :timeout finite positive seconds (default 30), in-memory :password or callable :secret_provider; serial/reader and reader/device_path are mutually exclusive; no OTP slot; explicit mfa/mfa_token values conflict'
      # )

      public_class_method def self.login(opts = {})
        PWN::Auth::Prompt.validate_mfa_options(opts)
        browser_obj = opts[:browser_obj]
        username = opts[:username].to_s.scrub.strip.chomp
        password = opts[:password]

        browser = browser_obj[:browser]

        if password.nil?
          password = PWN::Auth::Prompt.mask_password
        else
          password = opts[:password].to_s
        end
        mfa = opts[:mfa]
        yubikey = opts[:yubikey]
        mfa_token = opts[:mfa_token].to_s.scrub.strip.chomp
        mfa_token = mfa.to_s.scrub.strip.chomp if mfa_token.empty? && mfa.is_a?(String)

        browser.goto('https://github.com/login')

        browser.text_field(name: 'login').wait_until(&:present?).set(username)
        browser.text_field(name: 'password').wait_until(&:present?).set(password)
        browser.input(name: 'commit').click!

        if mfa || !mfa_token.empty? || !yubikey.nil?
          until browser.url == 'https://github.com/' ||
                browser.url.include?('https://github.com/dashboard') ||
                (
                  browser.url.start_with?('https://github.com/') &&
                  !browser.url.include?('/login') &&
                  !browser.url.include?('/session')
                )

            mfa_field = if browser.text_field(name: 'app_otp').exist?
                          browser.text_field(name: 'app_otp')
                        elsif browser.text_field(id: 'app_totp').exist?
                          browser.text_field(id: 'app_totp')
                        elsif browser.text_field(name: 'otp').exist?
                          browser.text_field(name: 'otp')
                        else
                          raise ArgumentError, 'YubiKey OATH requires an authenticator challenge, not SMS' unless yubikey.nil?

                          browser.text_field(name: 'sms_otp')
                        end
            mfa_field.wait_until(&:present?)

            token = if mfa_token.empty?
                      PWN::Auth::Prompt.mfa(prompt: 'enter mfa token', yubikey: yubikey)
                    else
                      consumed = mfa_token
                      mfa_token = ''
                      consumed
                    end

            mfa_field.set(token)

            if browser.input(name: 'commit').exist?
              browser.input(name: 'commit').click!
            elsif browser.button(type: 'submit').exist?
              browser.button(type: 'submit').click!
            end
            sleep 3
          end
          print "\n"
        end

        browser_obj
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # browser_obj = PWN::SCM::Github.logout(
      #   browser_obj: 'required - browser_obj returned from #open method'
      # )

      public_class_method def self.logout(opts = {})
        browser_obj = opts[:browser_obj]

        browser = browser_obj[:browser]
        browser.goto('https://github.com/logout')
        if browser.input(name: 'commit').exist?
          browser.input(name: 'commit').wait_until(&:present?).click!
        elsif browser.button(name: 'commit').exist?
          browser.button(name: 'commit').wait_until(&:present?).click!
        else
          browser.button(text: 'Sign out').wait_until(&:present?).click!
        end

        browser_obj
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # browser_obj = PWN::SCM::Github.close(
      #   browser_obj: 'required - browser_obj returned from #open method'
      # )

      public_class_method def self.close(opts = {})
        browser_obj = opts[:browser_obj]
        PWN::HTTP::TransparentBrowser.close(
          browser_obj: browser_obj
        )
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
          # Run download all gists and return its result
          #{self}.download_all_gists(
            username: 'optional - username of gists to backup (default PWN::Config::Env.dig(:scm, :github)[:username])',
            target_dir: 'required - target directory to save respective gists'
          )

          # Run workflow runs and return its result
          #{self}.workflow_runs(
            owner: 'required - repo owner (default PWN::Config::Env.dig(:scm, :github)[:username])',
            repo: 'required - repo name',
            workflow: 'optional - workflow file name or id (e.g. install-matrix.yml). Omit for all runs.',
            params: 'optional - {branch:, status:, per_page:, page:}',
            token: 'optional - token value consumed by #workflow_runs'
          )

          # Run workflow run jobs and return its result
          #{self}.workflow_run_jobs(
            owner: 'required - repo owner (default PWN::Config::Env.dig(:scm, :github)[:username])',
            repo: 'required - repo name',
            run_id: 'required - workflow run id',
            params: 'optional - params value consumed by #workflow_run_jobs',
            token: 'optional - token value consumed by #workflow_run_jobs'
          )

          # Run job log and return its result
          #{self}.job_log(
            owner: 'required - repo owner (default PWN::Config::Env.dig(:scm, :github)[:username])',
            repo: 'required - repo name',
            job_id: 'required - job id from workflow_run_jobs',
            token: 'optional - token value consumed by #job_log'
          )

          # Open a pull request for finding remediations and optional SARIF.
          #{self}.open_fix_pr(
            owner: 'optional - repo owner (default PWN::Config::Env.dig(:scm, :github)[:username])',
            repo: 'required - repo name',
            title: 'required - pull request title',
            head: 'required - branch containing the fix',
            base: 'optional - base branch (defaults to main)',
            body: 'optional - pull request body',
            sarif_path: 'optional - absolute SARIF path mentioned in the body',
            token: 'optional - PAT (default PWN::Config::Env.dig(:scm, :github)[:personal_access_token])'
          )

          # Run api and return its result
          #{self}.api(
            path: 'required - REST path relative to https://api.github.com (e.g. repos/0dayinc/pwn/releases/latest)',
            method: 'optional - :get|:post|:put|:patch|:delete (default :get)',
            params: 'optional - query params Hash',
            body: 'optional - request body Hash/Array/String for POST/PUT/PATCH',
            token: 'optional - PAT (default PWN::Config::Env.dig(:scm, :github)[:personal_access_token])',
            raw: 'optional - return raw RestClient::Response instead of parsed JSON (default false)'
          )

          # Thin wrapper around the `gh` CLI with GH_TOKEN injected from PWN::Config::Env so
          #{self}.gh(
            cmd: 'required - argv Array or shellword-quoted gh subcommand string; metacharacters are literal, never shell-expanded',
            token: 'optional - PAT (default PWN::Config::Env.dig(:scm, :github)[:personal_access_token])'
          )

# Open a browser session on github.com and return a handle.
#{self}.open(
  browser_type: 'optional - :firefox|:chrome|:ie|:headless (Defaults to :firefox)',
  proxy: 'optional - scheme://proxy_host:port || tor'
)

# Log in with manual MFA or explicitly selected YubiKey OATH.
# YubiKey enables MFA even when mfa is false; failures never fall back to a prompt.
# Configure the service for an authenticator challenge, not SMS.
# Example yubikey: { account: 'EXACT_OATH_NAME', confirm: true, serial: '123456', timeout: 30 }
# Explicit consent is required: HOTP advances counters and protected OATH accounts may require authentication; no automatic repair or deletion occurs.
# Reject conflicting explicit tokens before any login action.
#{self}.login(
  browser_obj: 'required - browser_obj returned from #open method',
  username: 'required - username value consumed by #login',
  password: 'optional - passwd (will prompt if blank)',
  mfa: 'optional - MFA / TOTP token string, or true to prompt (defaults to false)',
  mfa_token: 'optional - MFA / TOTP token used to reach a post-authenticated state',
  yubikey: 'optional - Hash selecting an exact OATH account (required :account and literal :confirm true); optional :serial exact decimal String, :reader or :device_path nonempty control-free String, :connection native exchange object, :timeout finite positive seconds (default 30), in-memory :password or callable :secret_provider; serial/reader and reader/device_path are mutually exclusive; no OTP slot; explicit mfa/mfa_token values conflict'
)

# Sign the browser session out of github.com.
#{self}.logout(
  browser_obj: 'required - browser_obj returned from #open method'
)

# Close a browser session previously returned by #open.
#{self}.close(
  browser_obj: 'required - browser_obj returned from #open method'
)

          # Print the AUTHOR(S) string for this module.
          #{self}.authors
        "
        constants.sort
      end
    end
  end
end
