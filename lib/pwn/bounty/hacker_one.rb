# frozen_string_literal: true

require 'base64'
require 'json'
require 'rest-client'

module PWN
  module Bounty
    # This plugin is used for interacting w/ HackerOne's Hacker REST API using
    # the 'rest' browser type of PWN::HTTP::TransparentBrowser.
    #
    # Spec: https://api.hackerone.com/getting-started-hacker-api/#getting-started-hacker-api
    #
    # Auth: HTTP Basic on every request (username + API token).
    # Base: https://api.hackerone.com/v1/hackers/
    #
    # Credentials are sourced from PWN::Config::Env.dig(:bounty, :hackerone):
    #   bounty:
    #     hackerone:
    #       username: your-h1-username
    #       api_key:  your-h1-api-token
    module HackerOne
      @@logger = PWN::Log::PWNLogger.create

      BASE_H1_API_URI = 'https://api.hackerone.com/v1/hackers'

      # Resolve username: explicit opt -> PWN::Config::Env -> ENV
      private_class_method def self.resolve_username(opts = {})
        opts[:username] ||
          PWN::Config::Env.dig(:bounty, :hackerone, :username) ||
          ENV.fetch('HACKERONE_USERNAME', nil)
      end

      # Resolve API token: explicit opt -> PWN::Config::Env -> ENV
      # Accepts :api_key, :token, or :api_token aliases.
      private_class_method def self.resolve_api_key(opts = {})
        opts[:api_key] ||
          opts[:token] ||
          opts[:api_token] ||
          PWN::Config::Env.dig(:bounty, :hackerone, :api_key) ||
          PWN::Config::Env.dig(:bounty, :hackerone, :token) ||
          ENV.fetch('HACKERONE_API_KEY', nil) ||
          ENV.fetch('HACKERONE_TOKEN', nil)
      end

      # Supported Method Parameters::
      # h1_rest_call(
      #   http_method: 'optional HTTP method (defaults to GET)',
      #   rest_call: 'required rest path relative to /v1/hackers (e.g. "me/reports")',
      #   params: 'optional query params Hash',
      #   http_body: 'optional HTTP body (Hash/Array auto-JSONified; String passed through)',
      #   username: 'optional - HackerOne username (default PWN::Config::Env)',
      #   api_key: 'optional - HackerOne API token (default PWN::Config::Env)',
      #   raw: 'optional - return raw RestClient::Response (default false)'
      # )

      private_class_method def self.h1_rest_call(opts = {})
        http_method = if opts[:http_method].nil?
                        :get
                      else
                        opts[:http_method].to_s.scrub.to_sym
                      end
        rest_call = opts[:rest_call].to_s.scrub.sub(%r{\A/}, '')
        params = opts[:params]
        http_body = opts[:http_body]
        http_body = http_body.to_json if http_body.is_a?(Hash) || http_body.is_a?(Array)
        raw = opts[:raw]

        username = resolve_username(opts).to_s.scrub
        api_key = resolve_api_key(opts).to_s.scrub
        raise 'ERROR: HackerOne username missing - set bounty.hackerone.username in ~/.pwn/pwn.yaml' if username.empty?
        raise 'ERROR: HackerOne api_key missing - set bounty.hackerone.api_key in ~/.pwn/pwn.yaml' if api_key.empty?

        basic_auth_header = "Basic #{Base64.strict_encode64("#{username}:#{api_key}")}"

        headers = {
          authorization: basic_auth_header,
          accept: 'application/json',
          content_type: 'application/json; charset=UTF-8'
        }
        headers[:params] = params if params

        browser_obj = PWN::HTTP::TransparentBrowser.open(browser_type: :rest)
        rest_client = browser_obj[:browser]::Request

        url = rest_call.empty? ? BASE_H1_API_URI : "#{BASE_H1_API_URI}/#{rest_call}"

        response = rest_client.execute(
          method: http_method,
          url: url,
          headers: headers,
          payload: http_body,
          verify_ssl: true
        )

        return response if raw
        return {} if response.code == 204

        JSON.parse(response.body, symbolize_names: true)
      rescue ::RestClient::TooManyRequests
        retry_count = retry_count.to_i + 1
        raise if retry_count > 3

        @@logger.warn('HackerOne rate limit (429). Sleeping 10s then retrying...')
        sleep 10
        retry
      rescue ::RestClient::Unauthorized, ::RestClient::Forbidden,
             ::RestClient::BadRequest, ::RestClient::NotFound,
             ::RestClient::UnprocessableEntity => e
        @@logger.error("HackerOne #{e.class}: #{e.response&.body}")
        raise e
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # h1_obj = PWN::Bounty::HackerOne.login(
      #   username: 'optional - username (default PWN::Config::Env.dig(:bounty, :hackerone)[:username])',
      #   api_key: 'optional - api token (default PWN::Config::Env; will prompt if still nil)',
      #   token: 'optional - alias for api_key'
      # )
      # Backward-compatible session object. Auth is HTTP Basic on every subsequent
      # call; login simply resolves + validates credentials against me/reports.

      public_class_method def self.login(opts = {})
        username = resolve_username(opts)
        api_key = resolve_api_key(opts)

        api_key = PWN::Auth::Prompt.mask_password if api_key.nil? || api_key.to_s.empty?

        username = username.to_s.scrub
        api_key = api_key.to_s.scrub
        raise 'ERROR: HackerOne username required' if username.empty?
        raise 'ERROR: HackerOne api_key required' if api_key.empty?

        @@logger.info("Validating HackerOne Hacker API credentials for #{username}")
        # Prefer a cheap authenticated endpoint (balance is small; me/reports is list)
        h1_rest_call(
          rest_call: 'payments/balance',
          username: username,
          api_key: api_key
        )

        {
          username: username,
          api_key: api_key,
          base_h1_api_uri: BASE_H1_API_URI
        }
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # response = PWN::Bounty::HackerOne.api(
      #   path: 'required - path relative to /v1/hackers (e.g. "me/reports")',
      #   method: 'optional - :get|:post|:put|:patch|:delete (default :get)',
      #   params: 'optional - query params Hash',
      #   body: 'optional - request body Hash/Array/String',
      #   username: 'optional',
      #   api_key: 'optional',
      #   h1_obj: 'optional - session from #login (supplies username/api_key)',
      #   raw: 'optional - return raw response (default false)'
      # )

      public_class_method def self.api(opts = {})
        creds = creds_from(opts)
        h1_rest_call(
          http_method: opts[:method] || opts[:http_method] || :get,
          rest_call: opts[:path].to_s.delete_prefix('/'),
          params: opts[:params],
          http_body: opts[:body] || opts[:http_body],
          username: creds[:username],
          api_key: creds[:api_key],
          raw: opts[:raw]
        )
      rescue StandardError => e
        raise e
      end

      # Pull username/api_key from opts or h1_obj session.
      private_class_method def self.creds_from(opts = {})
        h1_obj = opts[:h1_obj] || {}
        {
          username: opts[:username] || h1_obj[:username],
          api_key: opts[:api_key] || opts[:token] || opts[:api_token] || h1_obj[:api_key] || h1_obj[:token]
        }
      end

      # ---- Reports -------------------------------------------------------

      # Supported Method Parameters::
      # reports = PWN::Bounty::HackerOne.get_me_reports(
      #   params: 'optional - query params Hash (e.g. page/filter)',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.get_me_reports(opts = {})
        creds = creds_from(opts)
        h1_rest_call(
          rest_call: 'me/reports',
          params: opts[:params],
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # report = PWN::Bounty::HackerOne.get_report(
      #   id: 'required - report id',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.get_report(opts = {})
        id = opts[:id]
        raise 'ERROR: report id required' if id.nil? || id.to_s.empty?

        creds = creds_from(opts)
        h1_rest_call(
          rest_call: "reports/#{id}",
          params: opts[:params],
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # report = PWN::Bounty::HackerOne.create_report(
      #   team_handle: 'required - program handle',
      #   title: 'required - report title',
      #   vulnerability_information: 'required - detailed description',
      #   impact: 'optional - impact text',
      #   severity_rating: 'optional - none|low|medium|high|critical',
      #   weakness_id: 'optional - weakness id integer',
      #   structured_scope_id: 'optional - structured scope id',
      #   body: 'optional - full JSON:API body Hash (overrides attribute kwargs)',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.create_report(opts = {})
        creds = creds_from(opts)
        http_body = opts[:body]
        if http_body.nil?
          attrs = {
            team_handle: opts[:team_handle],
            title: opts[:title],
            vulnerability_information: opts[:vulnerability_information]
          }
          attrs[:impact] = opts[:impact] if opts.key?(:impact)
          attrs[:severity_rating] = opts[:severity_rating] if opts.key?(:severity_rating)
          attrs[:weakness_id] = opts[:weakness_id] if opts.key?(:weakness_id)
          attrs[:structured_scope_id] = opts[:structured_scope_id] if opts.key?(:structured_scope_id)

          raise 'ERROR: team_handle required' if attrs[:team_handle].to_s.empty?
          raise 'ERROR: title required' if attrs[:title].to_s.empty?
          raise 'ERROR: vulnerability_information required' if attrs[:vulnerability_information].to_s.empty?

          http_body = {
            data: {
              type: 'report',
              attributes: attrs
            }
          }
        end

        h1_rest_call(
          http_method: :post,
          rest_call: 'reports',
          http_body: http_body,
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # ---- Payments ------------------------------------------------------

      # Supported Method Parameters::
      # balance = PWN::Bounty::HackerOne.get_balance(
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.get_balance(opts = {})
        creds = creds_from(opts)
        h1_rest_call(
          rest_call: 'payments/balance',
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # earnings = PWN::Bounty::HackerOne.get_earnings(
      #   params: 'optional - query params Hash',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.get_earnings(opts = {})
        creds = creds_from(opts)
        h1_rest_call(
          rest_call: 'payments/earnings',
          params: opts[:params],
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # payouts = PWN::Bounty::HackerOne.get_payouts(
      #   params: 'optional - query params Hash',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.get_payouts(opts = {})
        creds = creds_from(opts)
        h1_rest_call(
          rest_call: 'payments/payouts',
          params: opts[:params],
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # ---- Programs -------------------------------------------------------

      # Supported Method Parameters::
      # programs = PWN::Bounty::HackerOne.get_programs(
      #   params: 'optional - query params Hash',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.get_programs(opts = {})
        creds = creds_from(opts)
        h1_rest_call(
          rest_call: 'programs',
          params: opts[:params],
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # program = PWN::Bounty::HackerOne.get_program(
      #   handle: 'required - program handle',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.get_program(opts = {})
        handle = opts[:handle].to_s.scrub
        raise 'ERROR: program handle required' if handle.empty?

        creds = creds_from(opts)
        h1_rest_call(
          rest_call: "programs/#{handle}",
          params: opts[:params],
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # scopes = PWN::Bounty::HackerOne.get_structured_scopes(
      #   handle: 'required - program handle',
      #   params: 'optional',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.get_structured_scopes(opts = {})
        handle = opts[:handle].to_s.scrub
        raise 'ERROR: program handle required' if handle.empty?

        creds = creds_from(opts)
        h1_rest_call(
          rest_call: "programs/#{handle}/structured_scopes",
          params: opts[:params],
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # exclusions = PWN::Bounty::HackerOne.get_scope_exclusions(
      #   handle: 'required - program handle',
      #   params: 'optional',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.get_scope_exclusions(opts = {})
        handle = opts[:handle].to_s.scrub
        raise 'ERROR: program handle required' if handle.empty?

        creds = creds_from(opts)
        h1_rest_call(
          rest_call: "programs/#{handle}/scope_exclusions",
          params: opts[:params],
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # weaknesses = PWN::Bounty::HackerOne.get_weaknesses(
      #   handle: 'required - program handle',
      #   params: 'optional',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.get_weaknesses(opts = {})
        handle = opts[:handle].to_s.scrub
        raise 'ERROR: program handle required' if handle.empty?

        creds = creds_from(opts)
        h1_rest_call(
          rest_call: "programs/#{handle}/weaknesses",
          params: opts[:params],
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # ---- Hacktivity -----------------------------------------------------

      # Supported Method Parameters::
      # items = PWN::Bounty::HackerOne.get_hacktivity(
      #   params: 'optional - query params Hash',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.get_hacktivity(opts = {})
        creds = creds_from(opts)
        h1_rest_call(
          rest_call: 'hacktivity',
          params: opts[:params],
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # ---- Report Intents ------------------------------------------------

      # Supported Method Parameters::
      # intents = PWN::Bounty::HackerOne.get_report_intents(
      #   params: 'optional',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.get_report_intents(opts = {})
        creds = creds_from(opts)
        h1_rest_call(
          rest_call: 'report_intents',
          params: opts[:params],
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # intent = PWN::Bounty::HackerOne.get_report_intent(
      #   id: 'required - report intent id',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.get_report_intent(opts = {})
        id = opts[:id]
        raise 'ERROR: report intent id required' if id.nil? || id.to_s.empty?

        creds = creds_from(opts)
        h1_rest_call(
          rest_call: "report_intents/#{id}",
          params: opts[:params],
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # intent = PWN::Bounty::HackerOne.create_report_intent(
      #   body: 'required - full JSON:API body Hash',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.create_report_intent(opts = {})
        body = opts[:body]
        raise 'ERROR: body required for create_report_intent' if body.nil?

        creds = creds_from(opts)
        h1_rest_call(
          http_method: :post,
          rest_call: 'report_intents',
          http_body: body,
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # intent = PWN::Bounty::HackerOne.update_report_intent(
      #   id: 'required - report intent id',
      #   body: 'required - full JSON:API body Hash',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.update_report_intent(opts = {})
        id = opts[:id]
        body = opts[:body]
        raise 'ERROR: report intent id required' if id.nil? || id.to_s.empty?
        raise 'ERROR: body required for update_report_intent' if body.nil?

        creds = creds_from(opts)
        h1_rest_call(
          http_method: :put,
          rest_call: "report_intents/#{id}",
          http_body: body,
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # result = PWN::Bounty::HackerOne.delete_report_intent(
      #   id: 'required - report intent id',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.delete_report_intent(opts = {})
        id = opts[:id]
        raise 'ERROR: report intent id required' if id.nil? || id.to_s.empty?

        creds = creds_from(opts)
        h1_rest_call(
          http_method: :delete,
          rest_call: "report_intents/#{id}",
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # result = PWN::Bounty::HackerOne.submit_report_intent(
      #   id: 'required - report intent id',
      #   body: 'optional - JSON:API body Hash',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.submit_report_intent(opts = {})
        id = opts[:id]
        raise 'ERROR: report intent id required' if id.nil? || id.to_s.empty?

        creds = creds_from(opts)
        h1_rest_call(
          http_method: :post,
          rest_call: "report_intents/#{id}/submit",
          http_body: opts[:body],
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # attachments = PWN::Bounty::HackerOne.get_report_intent_attachments(
      #   report_intent_id: 'required - report intent id',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.get_report_intent_attachments(opts = {})
        rid = opts[:report_intent_id] || opts[:id]
        raise 'ERROR: report_intent_id required' if rid.nil? || rid.to_s.empty?

        creds = creds_from(opts)
        h1_rest_call(
          rest_call: "report_intents/#{rid}/attachments",
          params: opts[:params],
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # result = PWN::Bounty::HackerOne.delete_report_intent_attachment(
      #   report_intent_id: 'required - report intent id',
      #   id: 'required - attachment id',
      #   username: 'optional', api_key: 'optional', h1_obj: 'optional'
      # )

      public_class_method def self.delete_report_intent_attachment(opts = {})
        rid = opts[:report_intent_id]
        id = opts[:id]
        raise 'ERROR: report_intent_id required' if rid.nil? || rid.to_s.empty?
        raise 'ERROR: attachment id required' if id.nil? || id.to_s.empty?

        creds = creds_from(opts)
        h1_rest_call(
          http_method: :delete,
          rest_call: "report_intents/#{rid}/attachments/#{id}",
          username: creds[:username],
          api_key: creds[:api_key]
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # PWN::Bounty::HackerOne.logout(
      #   h1_obj: 'required h1_obj returned from #login method'
      # )
      # Clears the session hash in-place (no server-side session to destroy).

      public_class_method def self.logout(opts = {})
        h1_obj = opts[:h1_obj]
        @@logger.info('Clearing HackerOne session object...')
        h1_obj.clear if h1_obj.respond_to?(:clear)
        nil
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # browser_obj = PWN::Bounty::HackerOne.open(
      #   browser_type: 'optional - :firefox|:chrome|:ie|:headless (Defaults to :firefox)',
      #   proxy: 'optional - scheme://proxy_host:port || tor'
      # )

      public_class_method def self.open(opts = {})
        browser_obj = PWN::HTTP::TransparentBrowser.open(opts.dup)

        browser = browser_obj[:browser]
        browser.goto('https://www.hackerone.com')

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
      # programs_arr = PWN::Bounty::HackerOne.get_bounty_programs(
      #   min_payouts_enabled: 'optional - only display programs where payouts are > $0.00 (defaults to false)',
      #   suppress_progress: 'optional - suppress output (defaults to false)',
      #   proxy: 'optional - scheme://proxy_host:port || tor'
      # )

      public_class_method def self.get_bounty_programs(opts = {})
        min_payouts_enabled = opts[:min_payouts_enabled] || false
        raise 'ERROR: min_payouts_enabled should be true or false' unless [true, false].include?(min_payouts_enabled)

        suppress_progress = opts[:suppress_progress] || false
        raise 'ERROR: suppress_progress should be true or false' unless [true, false].include?(suppress_progress)

        proxy = opts[:proxy]

        browser_obj = PWN::HTTP::TransparentBrowser.open(
          browser_type: :rest,
          proxy: proxy
        )
        rest_client = browser_obj[:browser]
        rest_request = rest_client::Request

        graphql_endpoint = 'https://hackerone.com/graphql'
        headers = { content_type: 'application/json' }
        # NOTE: If you copy this payload to the pwn REPL
        # the triple dots ... attempt to execute commands
        # <cough>Pry CE</cough>
        query = "
          query GetBountyPrograms($after: String) {
            teams(
              first: 100,
              after: $after,
              where: { state: {_in: [soft_launched, public_mode]} }
            ) {
              edges {
                node {
                  handle
                  name
                  minimum_bounty
                }
              }
              pageInfo {
                endCursor
                hasNextPage
              }
            }
          }
        "

        programs_arr = []
        cursor = nil
        seen_cursors = []

        loop do
          payload = {
            operationName: 'GetBountyPrograms',
            variables: { after: cursor },
            query: query
          }

          rest_response = rest_request.execute(
            method: :post,
            url: graphql_endpoint,
            headers: headers,
            payload: payload.to_json.delete("\n"),
            verify_ssl: true
          )

          data = JSON.parse(rest_response.body, symbolize_names: true)
          raise "ERROR: HackerOne GraphQL: #{data[:errors].map { |error| error[:message] }.join('; ')}" if data[:errors]&.any?

          teams = data[:data][:teams][:edges]
          teams.each do |edge|
            team = edge[:node]
            min_payout = team[:minimum_bounty] ? team[:minimum_bounty].to_f : 0.0
            next if min_payouts_enabled && min_payout.zero?

            # next if min_payouts_enabled && min_payout.zero?

            print '.' unless suppress_progress

            min_payout_fmt = format('$%0.2f', min_payout)
            handle = team[:handle]
            link = "https://hackerone.com/#{handle}"
            scheme = URI.parse(link).scheme
            host = URI.parse(link).host
            path = URI.parse(link).path
            burp_target_config = "#{scheme}://#{host}/teams#{path}/assets/download_burp_project_file.json"

            bounty_program_hash = {
              name: handle,
              min_payout: min_payout_fmt,
              policy: "#{link}?view_policy=true",
              burp_target_config: burp_target_config,
              scope: "#{link}/policy_scopes",
              hacktivity: "#{link}/hacktivity",
              thanks: "#{link}/thanks",
              updates: "#{link}/updates",
              collaborators: "#{link}/collaborators"
            }
            programs_arr.push(bounty_program_hash)
          end

          page_info = data[:data][:teams][:pageInfo]
          break unless page_info[:hasNextPage]

          cursor = page_info[:endCursor]
          raise 'ERROR: HackerOne pagination returned a missing or repeated cursor' if cursor.to_s.empty? || seen_cursors.include?(cursor)

          seen_cursors << cursor
        end
        puts "\n"

        programs_arr.sort_by! { |p| -p[:min_payout].gsub('$', '').gsub(',', '').to_f }

        ai_analysis = if PWN::Config::Env.dig(:ai, :module_reflection)
                        PWN::AI::Agent::Tasks::HackerOne.analyze(
                          request: programs_arr.to_json,
                          type: :bounty_programs
                        )
                      end
        puts "\n\n#{ai_analysis}" unless ai_analysis.nil?

        programs_arr
      rescue RestClient::ExceptionWithResponse => e
        if e.response
          puts "HTTP RESPONSE CODE: #{e.response.code}"
          puts "HTTP RESPONSE HEADERS:\n#{e.response.headers}"
          puts "HTTP RESPONSE BODY:\n#{e.response.body}\n\n\n"
        end

        raise e
      rescue StandardError => e
        raise e
      ensure
        browser_obj = PWN::HTTP::TransparentBrowser.close(browser_obj: browser_obj) if browser_obj
        rest_client = nil if rest_client
        rest_request = nil if rest_request
      end

      # Supported Method Parameters::
      # scope_details = PWN::Bounty::HackerOne.get_scope_details(
      #   program_name: 'required - program name from #get_bounty_programs method',
      #   proxy: 'optional - scheme://proxy_host:port || tor'
      # )

      public_class_method def self.get_scope_details(opts = {})
        program_name = opts[:program_name]
        proxy = opts[:proxy]

        browser_obj = PWN::HTTP::TransparentBrowser.open(
          browser_type: :rest,
          proxy: proxy
        )
        rest_client = browser_obj[:browser]
        rest_request = rest_client::Request

        graphql_endpoint = 'https://hackerone.com/graphql'
        headers = { content_type: 'application/json' }
        # NOTE: If you copy this payload to the pwn REPL
        # the triple dots ... attempt to execute commands
        # <cough>Pry CE</cough>
        payload = {
          operationName: 'PolicySearchStructuredScopesQuery',
          variables: {
            handle: program_name,
            searchString: '',
            eligibleForSubmission: nil,
            eligibleForBounty: nil,
            asmTagIds: [],
            from: 0,
            size: 100,
            sort: {
              field: 'cvss_score',
              direction: 'DESC'
            },
            product_area: 'h1_assets',
            product_feature: 'policy_scopes'
          },
          query: 'query PolicySearchStructuredScopesQuery(
            $handle: String!,
            $searchString: String,
            $eligibleForSubmission: Boolean,
            $eligibleForBounty: Boolean,
            $minSeverityScore: SeverityRatingEnum,
            $asmTagIds: [Int],
            $from: Int, $size: Int, $sort: SortInput) {
              team(handle: $handle) {
                id
                structured_scopes_search(
                  search_string: $searchString
                  eligible_for_submission: $eligibleForSubmission
                  eligible_for_bounty: $eligibleForBounty
                  min_severity_score: $minSeverityScore
                  asm_tag_ids: $asmTagIds
                  from: $from
                  size: $size
                  sort: $sort
                ) {
                  nodes {
                    ... on StructuredScopeDocument {
                      id
                      ...PolicyScopeStructuredScopeDocument
                      __typename
                    }
                    __typename
                  }
                  pageInfo {
                    startCursor
                    hasPreviousPage
                    endCursor
                    hasNextPage
                    __typename
                  }
                  total_count
                  __typename
                }
                __typename
              }
            }

            fragment PolicyScopeStructuredScopeDocument on StructuredScopeDocument {
              id
              identifier
              display_name
              instruction
              cvss_score
              eligible_for_bounty
              eligible_for_submission
              asm_system_tags
              created_at
              updated_at
              attachments {
                id
                file_name
                file_size
                content_type
                expiring_url
                __typename
              }
              __typename
            }
          '
        }

        json_resp_hash = nil
        scope_nodes = []
        seen_ids = {}
        total_count = nil
        loop do
          rest_response = rest_request.execute(
            method: :post,
            url: graphql_endpoint,
            headers: headers,
            payload: payload.to_json.delete("\n"),
            verify_ssl: true
          )
          page = JSON.parse(rest_response.body, symbolize_names: true)
          raise "ERROR: HackerOne GraphQL: #{page[:errors].map { |error| error[:message] }.join('; ')}" if page[:errors]&.any?

          search = page.fetch(:data).fetch(:team).fetch(:structured_scopes_search)
          total_count ||= search.fetch(:total_count)
          raise 'ERROR: HackerOne scope pagination total_count changed during collection' unless search.fetch(:total_count) == total_count

          nodes = search.fetch(:nodes)
          nodes.each do |node|
            id = node.fetch(:id)
            raise 'ERROR: HackerOne pagination returned repeated result IDs' if seen_ids.key?(id)

            seen_ids[id] = true
          end
          json_resp_hash ||= page
          scope_nodes.concat(nodes)
          result_search = json_resp_hash[:data][:team][:structured_scopes_search]
          result_search[:nodes] = scope_nodes
          result_search[:pageInfo] = search[:pageInfo]
          has_next_page = search.fetch(:pageInfo).fetch(:hasNextPage)
          raise 'ERROR: HackerOne scope pagination count contradicts total_count/pageInfo' if scope_nodes.length > total_count || (!has_next_page && scope_nodes.length != total_count) || (has_next_page && scope_nodes.length == total_count)
          break unless has_next_page

          raise 'ERROR: HackerOne scope pagination returned an empty page' if nodes.empty?

          payload[:variables][:from] = scope_nodes.length
        end

        json_resp = {
          name: program_name,
          scope_details: json_resp_hash
        }

        ai_analysis = if PWN::Config::Env.dig(:ai, :module_reflection)
                        PWN::AI::Agent::Tasks::HackerOne.analyze(
                          request: json_resp.to_json,
                          type: :scope_details
                        )
                      end
        puts "\n\n#{ai_analysis}" unless ai_analysis.nil?

        json_resp
      rescue RestClient::ExceptionWithResponse => e
        if e.response
          puts "HTTP RESPONSE CODE: #{e.response.code}"
          puts "HTTP RESPONSE HEADERS:\n#{e.response.headers}"
          puts "HTTP RESPONSE BODY:\n#{e.response.body}\n\n\n"
        end

        raise e
      rescue StandardError => e
        raise e
      ensure
        browser_obj = PWN::HTTP::TransparentBrowser.close(browser_obj: browser_obj) if browser_obj
        rest_client = nil if rest_client
        rest_request = nil if rest_request
      end

      # Supported Method Parameters::
      # hacktivity = PWN::Bounty::HackerOne.browser_hacktivity(
      #   program_name: 'required - program name from #get_bounty_programs method',
      #   proxy: 'optional - scheme://proxy_host:port || tor'
      # )

      public_class_method def self.browser_hacktivity(opts = {})
        program_name = opts[:program_name]
        proxy = opts[:proxy]

        browser_obj = PWN::HTTP::TransparentBrowser.open(
          browser_type: :rest,
          proxy: proxy
        )
        rest_client = browser_obj[:browser]
        rest_request = rest_client::Request

        graphql_endpoint = 'https://hackerone.com/graphql'
        headers = { content_type: 'application/json' }
        # NOTE: If you copy this payload to the pwn REPL
        # the triple dots ... attempt to execute commands
        # <cough>Pry CE</cough>
        payload = {
          operationName: 'HacktivitySearchQuery',
          variables: {
            from: 0,
            product_area: 'other',
            product_feature: 'other',
            queryString: "team:(\"#{program_name}\")",
            size: 100,
            sort: {
              field: 'disclosed_at',
              direction: 'DESC'
            }
          },
          query: 'query HacktivitySearchQuery(
              $queryString: String!,
              $from: Int,
              $size: Int,
              $sort: SortInput!
            ) {
              me {
                id
                __typename
              }
              search(
                index: CompleteHacktivityReportIndex
                query_string: $queryString
                from: $from
                size: $size
                sort: $sort
              ) {
                __typename
                total_count
                nodes {
                  __typename
                  ... on HacktivityDocument {
                    id
                    _id
                    reporter {
                      id
                      username
                      name
                      __typename
                    }
                    cve_ids
                    cwe
                    severity_rating
                    upvoted: upvoted_by_current_user
                    public
                    report {
                      id
                      databaseId: _id
                      title
                      substate
                      url
                      disclosed_at
                      report_generated_content {
                        id
                        hacktivity_summary
                        __typename
                      }
                      __typename
                    }
                    votes
                    team {
                      id
                      handle
                      name
                      medium_profile_picture: profile_picture(size: medium)
                      url
                      currency
                      __typename
                    }
                    total_awarded_amount
                    latest_disclosable_action
                    latest_disclosable_activity_at
                    submitted_at
                    disclosed
                    has_collaboration
                    __typename
                  }
                }
              }
            }
          '
        }

        json_resp_hash = nil
        reports = []
        seen_ids = {}
        total_count = nil
        loop do
          rest_response = rest_request.execute(
            method: :post,
            url: graphql_endpoint,
            headers: headers,
            payload: payload.to_json.delete("\n"),
            verify_ssl: true
          )
          page = JSON.parse(rest_response.body, symbolize_names: true)
          raise "ERROR: HackerOne GraphQL: #{page[:errors].map { |error| error[:message] }.join('; ')}" if page[:errors]&.any?

          search = page.fetch(:data).fetch(:search)
          total_count ||= search.fetch(:total_count)
          raise 'ERROR: HackerOne hacktivity pagination total_count changed during collection' unless search.fetch(:total_count) == total_count

          nodes = search.fetch(:nodes)
          nodes.each do |node|
            id = node.fetch(:id)
            raise 'ERROR: HackerOne pagination returned repeated result IDs' if seen_ids.key?(id)

            seen_ids[id] = true
          end
          json_resp_hash ||= page
          reports.concat(nodes)
          json_resp_hash[:data][:search][:nodes] = reports
          raise 'ERROR: HackerOne hacktivity pagination count exceeds total_count' if reports.length > total_count
          break if reports.length == total_count

          raise 'ERROR: HackerOne hacktivity pagination returned an empty page' if nodes.empty?

          payload[:variables][:from] = reports.length
        end

        json_resp = {
          name: program_name,
          hacktivity: json_resp_hash
        }

        ai_analysis = if PWN::Config::Env.dig(:ai, :module_reflection)
                        PWN::AI::Agent::Tasks::HackerOne.analyze(
                          request: json_resp.to_json,
                          type: :hacktivity
                        )
                      end
        puts "\n\n#{ai_analysis}" unless ai_analysis.nil?

        json_resp
      rescue RestClient::ExceptionWithResponse => e
        if e.response
          puts "HTTP RESPONSE CODE: #{e.response.code}"
          puts "HTTP RESPONSE HEADERS:\n#{e.response.headers}"
          puts "HTTP RESPONSE BODY:\n#{e.response.body}\n\n\n"
        end

        raise e
      rescue StandardError => e
        raise e
      ensure
        browser_obj = PWN::HTTP::TransparentBrowser.close(browser_obj: browser_obj) if browser_obj
        rest_client = nil if rest_client
        rest_request = nil if rest_request
      end

      # Supported Method Parameters::
      # PWN::Bounty::HackerOne.save_burp_target_config_file(
      #   programs_arr: 'required - array of hashes returned from #get_bounty_programs method',
      #   browser_opts: 'optional - opts supported by PWN::HTTP::TransparentBrowser.open method',
      #   name: 'optional - name of burp target config file (defaults to ALL)',
      #   root_dir: 'optional - directory to save burp target config files (defaults to "./"))'
      # )

      public_class_method def self.save_burp_target_config_file(opts = {})
        programs_arr = opts[:programs_arr]
        raise 'ERROR: programs_arr should be data returned from #get_bounty_programs' unless programs_arr.any?

        browser_opts = opts[:browser_opts]
        raise 'ERROR: browser_opts should be a hash' unless browser_opts.nil? ||
                                                            browser_opts.is_a?(Hash)

        browser_opts = (browser_opts || {}).dup
        browser_opts[:browser_type] = :rest

        name = opts[:name]
        root_dir = opts[:root_dir]

        rest_obj = PWN::HTTP::TransparentBrowser.open(browser_opts)
        rest_client = rest_obj[:browser]::Request
        user_agent = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5_1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Safari/537.36'

        if name
          path = "./burp_target_config_file-#{name}.json" if opts[:root_dir].nil?
          path = "#{root_dir}/burp_target_config_file-#{name}.json" unless opts[:root_dir].nil?
          burp_download_link = programs_arr.select do |program|
            program[:name] == name
          end.first[:burp_target_config]

          resp = rest_client.execute(
            method: :get,
            headers: { user_agent: user_agent },
            url: burp_download_link
          )
          json_resp = JSON.parse(resp.body)

          puts "Saving to: #{path}"
          File.write(path, JSON.pretty_generate(json_resp))
        else
          programs_arr.each do |program|
            name = program[:name]
            burp_download_link = program[:burp_target_config]
            path = "./burp_target_config_file-#{name}.json" if opts[:root_dir].nil?
            path = "#{root_dir}/burp_target_config_file-#{name}.json" unless opts[:root_dir].nil?

            resp = rest_client.execute(
              method: :get,
              headers: { user_agent: user_agent },
              url: burp_download_link
            )
            json_resp = JSON.parse(resp.body)

            puts "Saving to: #{path}"
            File.write(path, JSON.pretty_generate(json_resp))
          rescue JSON::ParserError,
                 RestClient::NotFound
            puts '-'
            next
          end
        end
        puts 'complete.'
      rescue StandardError => e
        raise e
      ensure
        PWN::HTTP::TransparentBrowser.close(browser_obj: rest_obj) if rest_obj
      end

      # Supported Method Parameters::
      # browser_obj = PWN::Bounty::HackerOne.browser_login(
      #   browser_obj: 'required - browser_obj returned from #open method',
      #   username: 'required - username',
      #   password: 'optional - passwd (will prompt if blank)'
      # )

      public_class_method def self.browser_login(opts = {})
        browser_obj = opts[:browser_obj]
        username = opts[:username].to_s.scrub.strip.chomp
        password = opts[:password]

        browser = browser_obj[:browser]

        if password.nil?
          password = PWN::Auth::Prompt.mask_password
        else
          password = opts[:password].to_s
        end

        browser.goto('https://hackerone.com/users/sign_in')

        browser.text_field(name: 'user[email]').wait_until(&:present?).set(username)
        browser.text_field(name: 'user[password]').wait_until(&:present?).set(password)
        browser.button(name: 'commit').click!

        browser_obj
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # browser_obj = PWN::Bounty::HackerOne.browser_logout(
      #   browser_obj: 'required - browser_obj returned from #open method'
      # )

      public_class_method def self.browser_logout(opts = {})
        browser_obj = opts[:browser_obj]

        browser = browser_obj[:browser]
        browser.i(class: 'icon-arrow-closure').click!
        browser.link(index: 16).click!

        browser_obj
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # browser_obj = PWN::Bounty::HackerOne.close(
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
          # Run login and return its result
          #{self}.login(
            username: 'optional - username (default PWN::Config::Env.dig(:bounty, :hackerone)[:username])',
            api_key: 'optional - api token (default PWN::Config::Env; will prompt if still nil)',
            token: 'optional - alias for api_key'
          )

          # Run api and return its result
          #{self}.api(
            path: 'required - path relative to /v1/hackers (e.g. me/reports)',
            method: 'optional - :get|:post|:put|:patch|:delete (default :get)',
            params: 'optional - query params Hash',
            body: 'optional - request body Hash/Array/String (defaults to opts[:http_body])',
            username: 'optional - username value consumed by #api',
            api_key: 'optional - api key value consumed by #api',
            h1_obj: 'optional - session from #login (supplies username/api_key)',
            raw: 'optional - return raw response (default false)',
            http_method: 'optional - http method value consumed by #api (defaults to :get)',
            http_body: 'optional - http body value consumed by #api'
          )

          # ---- Reports -------------------------------------------------------
          #{self}.get_me_reports(
            params: 'optional - query params Hash (e.g. page/filter)',
            username: 'optional - optional, api_key: optional, h1_obj: optional'
          )

          # Run get report and return its result
          #{self}.get_report(
            id: 'required - report id',
            username: 'optional - optional, api_key: optional, h1_obj: optional',
            params: 'optional - params value consumed by #get_report'
          )

          # Run create report and return its result
          #{self}.create_report(
            team_handle: 'required - program handle',
            title: 'required - report title',
            vulnerability_information: 'required - detailed description',
            impact: 'optional - impact text',
            severity_rating: 'optional - none|low|medium|high|critical',
            weakness_id: 'optional - weakness id integer',
            structured_scope_id: 'optional - structured scope id value consumed by #create_report',
            body: 'optional - full JSON:API body Hash (overrides attribute kwargs)',
            username: 'optional - optional, api_key: optional, h1_obj: optional'
          )

          # ---- Payments ------------------------------------------------------
          #{self}.get_balance(
            username: 'optional - optional, api_key: optional, h1_obj: optional'
          )

          # Run get earnings and return its result
          #{self}.get_earnings(
            params: 'optional - query params Hash',
            username: 'optional - optional, api_key: optional, h1_obj: optional'
          )

          # Run get payouts and return its result
          #{self}.get_payouts(
            params: 'optional - query params Hash',
            username: 'optional - optional, api_key: optional, h1_obj: optional'
          )

          # ---- Programs -------------------------------------------------------
          #{self}.get_programs(
            params: 'optional - query params Hash',
            username: 'optional - optional, api_key: optional, h1_obj: optional'
          )

          # Run get program and return its result
          #{self}.get_program(
            handle: 'required - program handle',
            username: 'optional - optional, api_key: optional, h1_obj: optional',
            params: 'optional - params value consumed by #get_program'
          )

          # Run get structured scopes and return its result
          #{self}.get_structured_scopes(
            handle: 'required - program handle',
            params: 'optional - params value consumed by #get_structured_scopes',
            username: 'optional - optional, api_key: optional, h1_obj: optional'
          )

          # Run get scope exclusions and return its result
          #{self}.get_scope_exclusions(
            handle: 'required - program handle',
            params: 'optional - params value consumed by #get_scope_exclusions',
            username: 'optional - optional, api_key: optional, h1_obj: optional'
          )

          # Run get weaknesses and return its result
          #{self}.get_weaknesses(
            handle: 'required - program handle',
            params: 'optional - params value consumed by #get_weaknesses',
            username: 'optional - optional, api_key: optional, h1_obj: optional'
          )

          # ---- Hacktivity -----------------------------------------------------
          #{self}.get_hacktivity(
            params: 'optional - query params Hash',
            username: 'optional - optional, api_key: optional, h1_obj: optional'
          )

          # ---- Report Intents ------------------------------------------------
          #{self}.get_report_intents(
            params: 'optional - params value consumed by #get_report_intents',
            username: 'optional - optional, api_key: optional, h1_obj: optional'
          )

          # Run get report intent and return its result
          #{self}.get_report_intent(
            id: 'required - report intent id',
            username: 'optional - optional, api_key: optional, h1_obj: optional',
            params: 'optional - params value consumed by #get_report_intent'
          )

          # Run create report intent and return its result
          #{self}.create_report_intent(
            body: 'required - full JSON:API body Hash',
            username: 'optional - optional, api_key: optional, h1_obj: optional'
          )

          # Run update report intent and return its result
          #{self}.update_report_intent(
            id: 'required - report intent id',
            body: 'required - full JSON:API body Hash',
            username: 'optional - optional, api_key: optional, h1_obj: optional'
          )

          # Run delete report intent and return its result
          #{self}.delete_report_intent(
            id: 'required - report intent id',
            username: 'optional - optional, api_key: optional, h1_obj: optional'
          )

          # Run submit report intent and return its result
          #{self}.submit_report_intent(
            id: 'required - report intent id',
            body: 'optional - JSON:API body Hash',
            username: 'optional - optional, api_key: optional, h1_obj: optional'
          )

          # Run get report intent attachments and return its result
          #{self}.get_report_intent_attachments(
            report_intent_id: 'required - report intent id value consumed by #get_report_intent_attachments (defaults to opts[:id])',
            username: 'optional - optional, api_key: optional, h1_obj: optional',
            id: 'required - id value consumed by #get_report_intent_attachments',
            params: 'optional - params value consumed by #get_report_intent_attachments'
          )

          # Run delete report intent attachment and return its result
          #{self}.delete_report_intent_attachment(
            report_intent_id: 'required - report intent id value consumed by #delete_report_intent_attachment',
            id: 'required - attachment id',
            username: 'optional - optional, api_key: optional, h1_obj: optional'
          )

          # Clears the session hash in-place (no server-side session to destroy)
          #{self}.logout(
            h1_obj: 'required - required h1_obj returned from #login method'
          )

          # Open a session or connection and return a handle.
          #{self}.open(
            browser_type: 'optional - :firefox|:chrome|:ie|:headless (Defaults to :firefox)',
            proxy: 'optional - scheme://proxy_host:port || tor'
          )

          # Run get bounty programs and return its result
          #{self}.get_bounty_programs(
            min_payouts_enabled: 'optional - only display programs where payouts are > $0.00 (defaults to false)',
            suppress_progress: 'optional - suppress output (defaults to false)',
            proxy: 'optional - scheme://proxy_host:port || tor'
          )

          # Run get scope details and return its result
          #{self}.get_scope_details(
            program_name: 'required - program name from #get_bounty_programs method',
            proxy: 'optional - scheme://proxy_host:port || tor'
          )

          # Run get hacktivity and return its result
          #{self}.browser_hacktivity(
            program_name: 'required - program name from #get_bounty_programs method',
            proxy: 'optional - scheme://proxy_host:port || tor'
          )

          # Run save burp target config file and return its result
          #{self}.save_burp_target_config_file(
            programs_arr: 'required - array of hashes returned from #get_bounty_programs method',
            browser_opts: 'optional - opts supported by PWN::HTTP::TransparentBrowser.open method',
            name: 'optional - name of burp target config file (defaults to ALL)',
            root_dir: 'optional - directory to save burp target config files (defaults to ./))',
            browser_type: 'optional - :firefox, :chrome, :ie, or :headless (defaults to :firefox)'
          )

          # Run login and return its result
          #{self}.browser_login(
            browser_obj: 'required - browser_obj returned from #open method',
            username: 'required - username value consumed by #browser_login',
            password: 'optional - passwd (will prompt if blank)'
          )

          # Run logout and return its result
          #{self}.browser_logout(
            browser_obj: 'required - browser_obj returned from #open method'
          )

          # Close a session previously returned by #open.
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
