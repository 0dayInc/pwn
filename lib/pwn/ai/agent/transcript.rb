# frozen_string_literal: true

require 'json'
require 'fileutils'

module PWN
  module AI
    module Agent
      # The provider message Array of one request is an append-only
      # transcript. Between two compactions nothing above the newest message
      # changes, so a local engine's KV cache and the hosted prefix caches
      # serve every hop and a hop costs only the tokens that are new. When
      # the projected prompt would reach Result.budget_tokens the oldest span
      # is replaced by ONE summary — written by the model, folded
      # deterministically when the engine cannot — while the newest groups
      # stay verbatim. The replaced span is written to
      # ~/.pwn/artifacts/transcripts/<session>/compaction-<n>.jsonl first, so
      # nothing is lost and artifact_grep can reach it.
      module Transcript
        SUMMARY_MARK = '[pwn-ai] CONTEXT SUMMARY'
        # Share of the free window the verbatim tail keeps after a compaction.
        TAIL_SHARE = 0.3
        # Share of the free window one summary may take, never under the floor.
        SUMMARY_SHARE = 0.15
        SUMMARY_MIN_CHARS = 1_200
        # Tokens the tool schemas are assumed to cost before the first hop was
        # measured (the system prompt is a message and is counted directly).
        SCHEMA_TOKENS_GUESS = 6_000
        FOLD_HEAD = 240
        FOLD_TAIL = 120
        SPAN_BODY_HEAD = 1_024
        SPAN_BODY_TAIL = 256
        SUMMARY_SYSTEM = <<~TEXT
          You are compacting the working context of an autonomous agent that is
          still carrying out the operator request shown first. Write a
          continuation summary of the conversation span that follows, for the
          agent itself, in plain English and as dense as possible:
          1. the request's constraints and deliverables as stated;
          2. what has been done: the commands and tools run and what each
             established — hosts, endpoints, accounts, versions, files written
             (exact paths);
          3. findings and evidence so far, with the exact identifiers, URLs,
             payloads and outputs needed to reproduce them;
          4. what failed or was ruled out, so it is not repeated;
          5. open items and the next concrete step.
          Keep every exact value (paths, IDs, numbers, quoted output). Do not
          invent anything, do not add a goal, do not address the operator.
          Output the summary only.
        TEXT

        # Supported Method Parameters::
        # stats = PWN::AI::Agent::Transcript.prepare!(
        #   messages: 'required - provider message Array (mutated in place only when a compaction is due)',
        #   summarizer: 'optional - callable (system:, user:) returning the model-written summary text; nil folds deterministically',
        #   session_id: 'optional - session the replaced span is archived under (default Thread.current[:pwn_session_id])'
        # )
        # Called before every hop: compacts once when the projected prompt has
        # reached the token budget or the provider reported an overflowing
        # hop; otherwise leaves the Array untouched so the prompt prefix stays
        # byte-identical to the previous hop's.

        public_class_method def self.prepare!(opts = {})
          messages = opts[:messages]
          return nil unless messages.is_a?(Array) && messages.length > 2

          reason = compaction_reason(messages: messages)
          return nil unless reason

          compact!(opts.merge(reason: reason))
        end

        # Supported Method Parameters::
        # reason = PWN::AI::Agent::Transcript.compaction_reason(
        #   messages: 'required - provider message Array'
        # )
        # 'overflow' when the provider filled the window since the last check,
        # 'projected N >= budget' when the next prompt would, nil otherwise or
        # when the engine window is unknown.

        public_class_method def self.compaction_reason(opts = {})
          budget = Result.budget_tokens
          return nil unless budget.positive?

          state = current
          overflow = Result.budget&.dig(:overflow).to_i
          if overflow > state[:overflow_seen]
            state[:overflow_seen] = overflow
            return 'overflow'
          end

          projected = projected_tokens(messages: opts[:messages])
          projected >= budget ? "projected #{projected} >= #{budget}" : nil
        rescue StandardError
          nil
        end

        # Supported Method Parameters::
        # tokens = PWN::AI::Agent::Transcript.projected_tokens(
        #   messages: 'required - provider message Array'
        # )
        # The last measured prompt size plus the characters appended since,
        # at the learned chars-per-token; a character estimate before the
        # first measurement.

        public_class_method def self.projected_tokens(opts = {})
          chars = Result.message_bytes(messages: opts[:messages])
          budget = Result.budget
          cpt = (budget && budget[:cpt]) || Result::DEFAULT_CHARS_PER_TOKEN
          if budget && budget[:tokens].to_i.positive? && budget[:chars].to_i.positive?
            budget[:tokens].to_i + ((chars - budget[:chars].to_i) / cpt).ceil
          else
            (chars / cpt).ceil + SCHEMA_TOKENS_GUESS
          end
        rescue StandardError
          0
        end

        # Supported Method Parameters::
        # stats = PWN::AI::Agent::Transcript.compact!(
        #   messages: 'required - provider message Array (mutated in place)',
        #   summarizer: 'optional - callable (system:, user:) returning summary text; nil or a failure folds deterministically',
        #   session_id: 'optional - session the replaced span is archived under',
        #   tail_share: 'optional - share of Result.free_chars the verbatim tail keeps (default 0.3)',
        #   force: 'optional - compact even when only one group exists by folding its bodies (emergency shrink)',
        #   reason: 'optional - text for the log line'
        # )
        # Returns { evicted:, kept:, summary_chars:, method:, archive:, reason: }
        # or nil when there was nothing to replace.

        public_class_method def self.compact!(opts = {})
          messages = opts[:messages]
          return nil unless messages.is_a?(Array)

          head, body = split_head(messages: messages)
          previous = nil
          if summary_message?(msg: head.last)
            previous = head.last[:content].to_s.sub(/\A#{Regexp.escape(SUMMARY_MARK)}[^\n]*\n?/, '')
            head.pop
          end
          groups = group(messages: body)
          tail_groups = tail(groups: groups, room: (Result.free_chars * (opts[:tail_share] || TAIL_SHARE).to_f).floor)
          span = groups[0, groups.length - tail_groups.length].flatten
          if span.empty?
            return nil unless opts[:force] && tail_groups.any?

            span = tail_groups.first
            tail_groups = tail_groups.drop(1)
          end

          session_id = (opts[:session_id] || Thread.current[:pwn_session_id] || 'default').to_s
          archive = archive(span: span, session_id: session_id)
          request = head.find { |m| m[:role].to_s == 'user' }&.dig(:content).to_s
          summary, method = summarize(span: span, previous: previous, request: request, summarizer: opts[:summarizer])
          ledger = Progress.block if defined?(Progress) && Progress.respond_to?(:block)
          note = ["#{SUMMARY_MARK} (#{span.length} earlier messages replaced; verbatim copy: #{archive || 'unavailable'})", summary, ledger].compact.join("\n\n")
          kept = tail_groups.flatten
          messages.replace(head + [{ role: 'user', content: note }] + kept)
          state = current
          state[:compactions] += 1
          state[:bytes_evicted] += Result.message_bytes(messages: span)
          state[:last_reason] = opts[:reason].to_s
          { evicted: span.length, kept: kept.length, summary_chars: summary.length, method: method, archive: archive, reason: opts[:reason].to_s }
        rescue StandardError => e
          warn "[pwn-ai/transcript] compact swallowed: #{e.class}: #{e.message}"
          nil
        end

        # Supported Method Parameters::
        # PWN::AI::Agent::Transcript.summary_message?(
        #   msg: 'required - one provider message'
        # )

        public_class_method def self.summary_message?(opts = {})
          msg = opts[:msg]
          msg.is_a?(Hash) && msg[:role].to_s == 'user' && msg[:content].to_s.start_with?(SUMMARY_MARK)
        end

        # Supported Method Parameters::
        # state = PWN::AI::Agent::Transcript.current
        # => { compactions: 0, overflow_seen: 0, bytes_evicted: 0, last_reason: nil }

        public_class_method def self.current
          Thread.current[:pwn_transcript] ||= { compactions: 0, overflow_seen: 0, bytes_evicted: 0, last_reason: nil }
        end

        # Supported Method Parameters::
        # PWN::AI::Agent::Transcript.reset!

        public_class_method def self.reset!
          Thread.current[:pwn_transcript] = nil
        end

        # The leading system messages and the first user message (the operator
        # request), plus an existing summary message right after them.
        private_class_method def self.split_head(opts = {})
          messages = opts[:messages]
          head = []
          rest = messages.dup
          head << rest.shift while rest.any? && rest.first[:role].to_s == 'system'
          head << rest.shift if rest.any? && rest.first[:role].to_s == 'user'
          head << rest.shift if rest.any? && summary_message?(msg: rest.first)
          [head, rest]
        end

        # One group is an assistant message with the tool results that answer
        # it, or a lone user/assistant message. A cut never lands inside one.
        private_class_method def self.group(opts = {})
          groups = []
          Array(opts[:messages]).each do |msg|
            role = msg[:role].to_s
            if role == 'tool' && groups.any? && groups.last.first[:role].to_s == 'assistant'
              groups.last << msg
            else
              groups << [msg]
            end
          end
          groups
        end

        # The newest groups that fit the room; at least the newest one.
        private_class_method def self.tail(opts = {})
          kept = []
          used = 0
          Array(opts[:groups]).reverse_each do |grp|
            size = Result.message_bytes(messages: grp)
            break if kept.any? && used + size > opts[:room].to_i

            kept.unshift(grp)
            used += size
          end
          kept
        end

        private_class_method def self.archive(opts = {})
          dir = File.join(Dir.home, '.pwn', 'artifacts', 'transcripts', opts[:session_id].to_s.gsub(/[^A-Za-z0-9_.-]/, '_'))
          FileUtils.mkdir_p(dir)
          path = File.join(dir, "compaction-#{current[:compactions] + 1}.jsonl")
          File.open(path, 'a') do |f|
            opts[:span].each { |msg| f.puts(JSON.generate(Result.utf8_value(value: msg))) }
          end
          path
        rescue StandardError
          nil
        end

        private_class_method def self.summarize(opts = {})
          limit = [(Result.free_chars * SUMMARY_SHARE).floor, SUMMARY_MIN_CHARS].max
          text = nil
          method = 'fold'
          if opts[:summarizer].respond_to?(:call)
            begin
              text = opts[:summarizer].call(system: SUMMARY_SYSTEM, user: summary_request(opts.merge(limit: limit))).to_s.strip
              text = nil if text.empty? || text.length > limit * 2
              method = 'model' if text
            rescue StandardError => e
              warn "[pwn-ai/transcript] summary hop failed: #{e.class}: #{e.message}"
              text = nil
            end
          end
          text = text[0, limit] if text && text.length > limit
          text ||= fold(span: opts[:span], previous: opts[:previous], limit: limit)
          [text, method]
        end

        private_class_method def self.summary_request(opts = {})
          parts = []
          parts << "OPERATOR REQUEST:\n#{opts[:request]}" unless opts[:request].to_s.empty?
          parts << "PREVIOUS SUMMARY (already compacted work; carry its facts forward):\n#{opts[:previous]}" unless opts[:previous].to_s.empty?
          parts << "CONVERSATION SPAN:\n#{render_span(span: opts[:span], room: (Result.free_chars * 0.6).floor)}"
          parts << "Write the continuation summary now, at most #{opts[:limit]} characters."
          parts.join("\n\n")
        end

        # The span as text for the summary hop, newest first when it must be
        # cut so the most recent work is what the model sees whole.
        private_class_method def self.render_span(opts = {})
          lines = Array(opts[:span]).map { |msg| render_message(msg: msg, head: SPAN_BODY_HEAD, tail: SPAN_BODY_TAIL) }
          room = [opts[:room].to_i, SUMMARY_MIN_CHARS * 4].max
          kept = []
          used = 0
          lines.reverse_each do |line|
            break if kept.any? && used + line.length + 1 > room

            kept.unshift(line)
            used += line.length + 1
          end
          kept.unshift("[#{lines.length - kept.length} older messages omitted here; see the previous summary]") if kept.length < lines.length
          kept.join("\n")
        end

        private_class_method def self.render_message(opts = {})
          msg = opts[:msg]
          case msg[:role].to_s
          when 'assistant'
            calls = Array(msg[:tool_calls]).map { |tc| "#{tc.dig(:function, :name) || tc.dig('function', 'name')}(#{clip(text: (tc.dig(:function, :arguments) || tc.dig('function', 'arguments')).to_s, max: 400)})" }
            text = msg[:content].to_s.strip
            ["assistant: #{clip(text: text, max: opts[:head])}", *calls.map { |c| "  called #{c}" }].reject { |l| l == 'assistant: ' }.join("\n")
          when 'tool'
            "#{msg[:name] || 'tool'} → #{excerpt(text: msg[:content].to_s, head: opts[:head], tail: opts[:tail])}"
          else
            "#{msg[:role]}: #{clip(text: msg[:content].to_s, max: opts[:head])}"
          end
        end

        # Deterministic replacement when no summary hop is possible: the
        # previous summary, then the newest lines of the span that fit.
        private_class_method def self.fold(opts = {})
          limit = opts[:limit].to_i
          lines = Array(opts[:span]).map { |msg| render_message(msg: msg, head: FOLD_HEAD, tail: FOLD_TAIL) }
          previous = opts[:previous].to_s.strip
          room = previous.empty? ? limit : limit / 2
          kept = []
          used = 0
          lines.reverse_each do |line|
            break if kept.any? && used + line.length + 1 > room

            kept.unshift(line)
            used += line.length + 1
          end
          out = []
          out << "Earlier summary:\n#{clip(text: previous, max: limit / 2)}" unless previous.empty?
          out << "[#{lines.length - kept.length} older messages folded away]" if kept.length < lines.length
          out.concat(kept)
          out.join("\n")
        end

        private_class_method def self.excerpt(opts = {})
          text = Result.utf8_text(text: opts[:text])
          head = opts[:head].to_i
          tail = opts[:tail].to_i
          return text if text.length <= head + tail

          "#{text[0, head]} … [#{text.length - head - tail} chars] … #{text[-tail, tail]}".gsub(/\s+/, ' ')
        end

        private_class_method def self.clip(opts = {})
          text = Result.utf8_text(text: opts[:text]).gsub(/\s+/, ' ')
          max = opts[:max].to_i
          text.length > max ? "#{text[0, max]}…" : text
        end

        # Author(s):: 0day Inc. <support@0dayinc.com>

        public_class_method def self.authors
          "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
        end

        # Display Usage for this Module

        public_class_method def self.help
          puts "USAGE:
            # Before a hop: compact once when the projected prompt reached the token budget, else leave the Array untouched (prefix-stable).
            stats = #{self}.prepare!(
              messages: 'required - provider message Array (mutated in place only when a compaction is due)',
              summarizer: 'optional - callable (system:, user:) returning the model-written summary text; nil folds deterministically',
              session_id: 'optional - session the replaced span is archived under (default Thread.current[:pwn_session_id])'
            )

            # Why a compaction is due now: overflow, projected N >= budget, or nil.
            reason = #{self}.compaction_reason(
              messages: 'required - provider message Array'
            )

            # Prompt tokens the next hop is expected to cost.
            tokens = #{self}.projected_tokens(
              messages: 'required - provider message Array'
            )

            # Replace the oldest span with one summary message and keep the newest groups verbatim.
            stats = #{self}.compact!(
              messages: 'required - provider message Array (mutated in place)',
              summarizer: 'optional - callable (system:, user:) returning summary text; nil or a failure folds deterministically',
              session_id: 'optional - session the replaced span is archived under',
              tail_share: 'optional - share of Result.free_chars the verbatim tail keeps (default 0.3)',
              force: 'optional - compact even when only one group exists (emergency shrink)',
              reason: 'optional - text for the log line'
            )

            # True for the one user message that carries a CONTEXT SUMMARY.
            #{self}.summary_message?(
              msg: 'required - one provider message'
            )

            # Per-request state: compactions, overflow_seen, bytes_evicted, last_reason.
            state = #{self}.current

            # Forget the per-request state.
            #{self}.reset!

            # Print the AUTHOR(S) string for this module.
            #{self}.authors
          "
          constants.sort
        end
      end
    end
  end
end
