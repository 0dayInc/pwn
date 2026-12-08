# frozen_string_literal: true

module PWN
  module AI
    module Agent
      # Outcomes of a provider hop that did not return a message.
      #
      # A transient blip (HTTP 5xx, gateway/stream timeout, a tool_use_id
      # repair) is retried with a compacted history and a nudge until the
      # attempt budget is spent. A 401/403 is different: the provider judged
      # the whole payload, not the last tool result. The loop used to re-raise
      # it, so one moderation refusal (x.ai delivers its safety refusal as
      # HTTP 403 {"code":"permission-denied","error":"I'm sorry, I can't help
      # with that request."}) ended the mission with a fixed sentence and no
      # body. Refusals are classified with PWN::AI::HttpRetry.denial_kind;
      # :policy, :edge and :access can change when the conversation shrinks
      # (the same payload with its oldest tool batch spilled to artifacts is
      # accepted), so those are retried with a harder compaction; :credentials,
      # :quota and :plan cannot, so they propagate. When recoveries are spent
      # the refusal becomes a harness decision that carries the provider's
      # own (redacted) words.
      module ProviderHop
        MAX_REFUSAL_RECOVERIES = 2
        MAX_BLIPS = 5
        KINDS = %i[credentials quota policy edge plan access].freeze
        RECOVERABLE = %i[policy edge access].freeze
        TRANSIENT_RX = %r{HTTP 50[234]|Gateway Time-out|stream absolute timeout|tool_use_id|tool_result|not a class/module}i
        # "Grok denied the request (HTTP 403, cf-ray a1b2-SLC, policy). ..."
        LABELLED_RX = /\(HTTP 40[13](?:,[^()]*?)*,\s*(\w+)\)/
        # "Anthropic API Error: HTTP 403 (policy). ..."
        STATUS_LABEL_RX = /HTTP 40[13] \((\w+)\)/
        STATUS_RX = %r{HTTP[/ ]?(?:1\.\d )?(40[13])\b}
        SHRINK = [
          { keep_pairs: 3, max_chars: 800 },
          { keep_pairs: 1, max_chars: 400 }
        ].freeze

        # Supported Method Parameters::
        # transient = PWN::AI::Agent::ProviderHop.transient?(
        #   error: 'required - exception raised by the provider hop'
        # )

        public_class_method def self.transient?(opts = {})
          err = opts[:error]
          return false if err.nil? || PWN::AI::HttpRetry.denial_status(error: err)
          return true if PWN::AI::HttpRetry.retryable?(error: err)

          err.message.to_s.match?(TRANSIENT_RX)
        rescue StandardError
          false
        end

        # Supported Method Parameters::
        # text = PWN::AI::Agent::ProviderHop.blip_final_text(
        #   runtime: 'optional - PWN::AI::Agent::RequestRuntime that already retried the hop itself',
        #   attempts: 'required - transient blips seen this request',
        #   error: 'required - exception raised by the provider hop'
        # )

        public_class_method def self.blip_final_text(opts = {})
          runtime = opts[:runtime]
          attempts = opts[:attempts].to_i
          return nil if runtime.nil? && attempts < MAX_BLIPS

          tries = runtime&.last_provider_attempts || attempts
          "[pwn-ai] engine hop failed after #{tries} tries: #{opts[:error].message}"
        end

        # Supported Method Parameters::
        # text = PWN::AI::Agent::ProviderHop.blip_notice(
        #   error: 'required - exception raised by the provider hop'
        # )

        public_class_method def self.blip_notice(opts = {})
          "[pwn-ai] engine hop failed (transient). Keep calling CORE_TOOLS. Do not stop. (#{opts[:error].message.to_s[0, 180]})"
        end

        # Supported Method Parameters::
        # kind = PWN::AI::Agent::ProviderHop.refusal_kind(
        #   error: 'required - exception raised by the provider hop'
        # )

        public_class_method def self.refusal_kind(opts = {})
          err = opts[:error]
          return nil unless err.is_a?(Exception)

          detected = PWN::AI::HttpRetry.denial_kind(error: err)
          return detected if detected

          message = err.message.to_s
          status = message[STATUS_RX, 1]
          status ||= '401' if message.match?(/\bUnauthorized\b/)
          status ||= '403' if message.match?(/\bForbidden\b/)
          return nil if status.nil?

          labelled = (message[LABELLED_RX, 1] || message[STATUS_LABEL_RX, 1]).to_s.downcase.to_sym
          return labelled if KINDS.include?(labelled)

          PWN::AI::HttpRetry.denial_kind(detail: { status: status.to_i, headers: {}, body: message }) || (status == '401' ? :credentials : :access)
        end

        # Supported Method Parameters::
        # recoverable = PWN::AI::Agent::ProviderHop.refusal_recoverable?(
        #   kind: 'required - denial kind symbol from refusal_kind()',
        #   attempts: 'optional - recoveries already spent this request (default 0)'
        # )

        public_class_method def self.refusal_recoverable?(opts = {})
          RECOVERABLE.include?(opts[:kind]) && opts[:attempts].to_i < MAX_REFUSAL_RECOVERIES
        end

        # Supported Method Parameters::
        # plan = PWN::AI::Agent::ProviderHop.shrink_plan(
        #   attempt: 'required - 1-based recovery attempt number'
        # )

        public_class_method def self.shrink_plan(opts = {})
          SHRINK[[opts[:attempt].to_i, 1].max - 1] || SHRINK.last
        end

        # Supported Method Parameters::
        # said = PWN::AI::Agent::ProviderHop.provider_said(
        #   error: 'required - exception raised by the provider hop'
        # )

        public_class_method def self.provider_said(opts = {})
          err = opts[:error]
          said = PWN::AI::HttpRetry.response_message(error: err)
          said = err.message.to_s[/Provider said: (.*)\z/m, 1].to_s if said.empty?
          said = err.message.to_s if said.empty?
          said.gsub(/\s+/, ' ').strip[0, 512]
        end

        # Supported Method Parameters::
        # text = PWN::AI::Agent::ProviderHop.refusal_notice(
        #   kind: 'required - denial kind symbol from refusal_kind()',
        #   error: 'required - exception raised by the provider hop',
        #   attempt: 'required - 1-based recovery attempt number'
        # )

        public_class_method def self.refusal_notice(opts = {})
          plan = shrink_plan(attempt: opts[:attempt])
          "[pwn-ai] The provider rejected the previous request payload (HTTP 403 #{opts[:kind]}: #{provider_said(error: opts[:error])}). " \
            "Older tool results were moved out of the conversation (the newest #{plan[:keep_pairs]} tool batches stay; artifact paths remain readable with artifact_read). " \
            'The PROGRESS ledger above is authoritative. Continue the original request with native tool calls.'
        end

        # Supported Method Parameters::
        # text = PWN::AI::Agent::ProviderHop.refusal_final_text(
        #   kind: 'required - denial kind symbol from refusal_kind()',
        #   error: 'required - exception raised by the provider hop',
        #   attempts: 'required - recoveries spent before giving up',
        #   engine: 'optional - active engine name for the /model hint'
        # )

        public_class_method def self.refusal_final_text(opts = {})
          engine = opts[:engine].to_s
          hint = engine.empty? ? 'Switch engines with /model' : "Switch engines with /model (active: #{engine})"
          "[pwn-ai] provider refused the request payload (HTTP 403 #{opts[:kind]}) #{opts[:attempts].to_i + 1} times, " \
            "even after older tool results were removed from the conversation. Provider said: #{provider_said(error: opts[:error])} " \
            "#{hint}, or lower agent.history_keep_tool_pairs, then continue the mission."
        end

        # Supported Method Parameters::
        # outcome = PWN::AI::Agent::ProviderHop.recover_refusal!(
        #   error: 'required - exception raised by the provider hop (re-raised unless it is a recoverable payload refusal)',
        #   refusals: 'required - recoveries already spent this request',
        #   compactor: 'required - callable receiving the shrink plan Hash; it compacts the live message history',
        #   notice: 'required - callable receiving the user-role notice text to append after compaction',
        #   runtime: 'optional - PWN::AI::Agent::RequestRuntime; a final denial finishes it as blocked at the provider stage',
        #   log: 'optional - callable receiving RN log lines',
        #   engine: 'optional - active engine name for the /model hint'
        # )

        public_class_method def self.recover_refusal!(opts = {})
          err = opts[:error]
          denial = refusal_kind(error: err)
          if denial.nil? || !RECOVERABLE.include?(denial)
            # The outcome is recorded only once the denial is final: a denial
            # the next hop recovers from must not leave a blocked outcome.
            mark_denied!(runtime: opts[:runtime]) unless denial.nil?
            raise err
          end

          log = opts[:log]
          refusals = opts[:refusals].to_i
          unless refusal_recoverable?(kind: denial, attempts: refusals)
            log&.call("engine hop refused #{err.class} kind=#{denial} recoveries exhausted")
            mark_denied!(runtime: opts[:runtime])
            return { refusals: refusals, text: refusal_final_text(kind: denial, error: err, attempts: refusals, engine: opts[:engine]) }
          end

          refusals += 1
          log&.call("engine hop refused #{err.class} kind=#{denial} recovery=#{refusals}: #{err.message}")
          opts[:compactor].call(shrink_plan(attempt: refusals))
          opts[:notice].call(refusal_notice(kind: denial, error: err, attempt: refusals))
          { refusals: refusals, text: nil }
        end

        # A final 401/403 is the provider blocking the request: the submission
        # accounting keeps it apart from admission, planning and tool blocks.
        # Callers pass only classified denials (refusal_kind() returned a kind),
        # so a labelled provider message counts as much as a raw HTTP status.
        private_class_method def self.mark_denied!(opts = {})
          runtime = opts[:runtime]
          return unless runtime.respond_to?(:finish!) && runtime.respond_to?(:outcome) && runtime.outcome.nil?

          blocker = runtime.respond_to?(:blocker) ? runtime.blocker : nil
          unmet = runtime.respond_to?(:unmet) ? Array(runtime.unmet) : []
          runtime.finish!(status: 'blocked', stage: :provider, unmet: unmet + ['provider_access_denied', blocker].compact)
        end

        # Author(s):: 0day Inc. <support@0dayinc.com>

        public_class_method def self.authors
          "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
        end

        # Display Usage for this Module

        public_class_method def self.help
          puts "USAGE:
            # Whether a provider hop exception is a transient blip worth retrying
            transient = #{self}.transient?(
              error: 'required - exception raised by the provider hop'
            )

            # Final text once transient blips exhaust the attempt budget (nil while retries remain)
            text = #{self}.blip_final_text(
              runtime: 'optional - PWN::AI::Agent::RequestRuntime that already retried the hop itself',
              attempts: 'required - transient blips seen this request',
              error: 'required - exception raised by the provider hop'
            )

            # User-role nudge appended after a transient blip
            text = #{self}.blip_notice(
              error: 'required - exception raised by the provider hop'
            )

            # Classify a provider denial as :credentials, :quota, :policy, :edge, :plan or :access
            kind = #{self}.refusal_kind(
              error: 'required - exception raised by the provider hop'
            )

            # Decide whether shrinking the context may change the provider's answer
            recoverable = #{self}.refusal_recoverable?(
              kind: 'required - denial kind symbol from refusal_kind()',
              attempts: 'optional - recoveries already spent this request (default 0)'
            )

            # History compaction parameters for a recovery attempt
            plan = #{self}.shrink_plan(
              attempt: 'required - 1-based recovery attempt number'
            )

            # The provider's own one-line (redacted) explanation
            said = #{self}.provider_said(
              error: 'required - exception raised by the provider hop'
            )

            # User-role notice appended after the context was shrunk
            text = #{self}.refusal_notice(
              kind: 'required - denial kind symbol from refusal_kind()',
              error: 'required - exception raised by the provider hop',
              attempt: 'required - 1-based recovery attempt number'
            )

            # Final harness decision once refusal recoveries are exhausted
            text = #{self}.refusal_final_text(
              kind: 'required - denial kind symbol from refusal_kind()',
              error: 'required - exception raised by the provider hop',
              attempts: 'required - recoveries spent before giving up',
              engine: 'optional - active engine name for the /model hint'
            )

            # Run one refusal recovery step for the loop: re-raises non-refusals, compacts and notices, or returns the final text
            outcome = #{self}.recover_refusal!(
              error: 'required - exception raised by the provider hop (re-raised unless it is a recoverable payload refusal)',
              refusals: 'required - recoveries already spent this request',
              compactor: 'required - callable receiving the shrink plan Hash; it compacts the live message history',
              notice: 'required - callable receiving the user-role notice text to append after compaction',
              runtime: 'optional - PWN::AI::Agent::RequestRuntime; a final denial finishes it as blocked at the provider stage',
              log: 'optional - callable receiving RN log lines',
              engine: 'optional - active engine name for the /model hint'
            )

            # Print the AUTHOR(S) string for this module.
            #{self}.authors
          "
        end
      end
    end
  end
end
