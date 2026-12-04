# frozen_string_literal: true

require 'json'

module PWN
  module AI
    module Agent
      # Host-owned record of what a mission has already done. It is rebuilt
      # from tool dispatches, never from model prose, and re-injected after
      # history compaction so a model with a short context does not rediscover
      # the target from scratch once its earlier tool results are gone.
      module Progress
        MARK = '[pwn-ai] PROGRESS'
        MAX_URLS = 24
        MAX_PATHS = 12
        MAX_BYTES = 1_800
        PAGE_RUN_LIMIT = 6
        URL_RX = %r{https?://[^\s"'`<>\\)\]\},]+}
        PATH_RX = %r{(?<![\w./-])/(?:tmp|home|opt|var|srv|mnt|root)/[^\s"'`<>:;|&)\]\},]+}
        WRITE_RX = /(?:\btee\b|>|\bcp\b|\bmv\b|\binstall\b|\bdd\b|\s-[oO]\s|--output\b|\s-o[A-Za-z]*\s)/
        BOUNCED_REPLY_MARK = '[pwn-ai: earlier reply, not accepted as final'
        BOUNCED_REPLY_KEEP = 1_200

        # Supported Method Parameters::
        # ledger = PWN::AI::Agent::Progress.begin!(
        #   request: 'required - original request text'
        # )

        public_class_method def self.begin!(opts = {})
          # A nested Loop.run shares the thread: it feeds the outer ledger
          # instead of replacing it.
          return current if Thread.current[:pwn_loop_nested] && current

          Thread.current[:pwn_progress] = {
            request: opts[:request].to_s,
            tools: Hash.new(0),
            failed: Hash.new(0),
            urls: Set.new,
            hosts: Set.new,
            written: Set.new,
            findings: 0,
            drafts: {},
            pages: {},
            artifacts: 0,
            engagement: nil,
            unmet: [],
            started: Process.clock_gettime(Process::CLOCK_MONOTONIC)
          }
        end

        # Supported Method Parameters::
        # ledger = PWN::AI::Agent::Progress.current

        public_class_method def self.current
          Thread.current[:pwn_progress]
        end

        # Supported Method Parameters::
        # PWN::AI::Agent::Progress.note!(
        #   name: 'required - tool name that ran',
        #   args: 'required - tool arguments (Hash, or the provider JSON string)',
        #   result: 'required - raw tool result string'
        # )

        public_class_method def self.note!(opts = {})
          ledger = current
          return unless ledger

          name = opts[:name].to_s
          args = parse_args(args: opts[:args])
          result = opts[:result].to_s
          ok = success?(result: result)
          ledger[:tools][name] += 1
          ledger[:failed][name] += 1 unless ok
          blob = args.values.join(' ')
          blob.scan(URL_RX).each do |url|
            ledger[:urls] << url.sub(/[.,;:]+\z/, '')
            host = url[%r{\Ahttps?://([^/?#]+)}, 1]
            ledger[:hosts] << host if host
          end
          note_writes!(ledger: ledger, name: name, args: args, blob: blob, ok: ok)
          note_findings!(ledger: ledger, name: name, result: result, ok: ok)
          note_pages!(ledger: ledger, name: name, args: args, result: result, ok: ok)
          ledger[:artifacts] += 1 if result.include?('"artifact"') && result.include?('"handle"')
          ledger[:engagement] = args[:name] || args['name'] || ledger[:engagement] || 'open' if name == 'engagement_open' && ok
          ledger[:engagement] = nil if name == 'engagement_close' && ok
          ledger
        rescue StandardError
          current
        end

        # Supported Method Parameters::
        # raw = PWN::AI::Agent::Progress.paging_redirect(
        #   name: 'required - tool about to run',
        #   args: 'required - its arguments (Hash, or the provider JSON string)',
        #   keep_pairs: 'optional - tool pairs the history keeps (default ai.agent.history_keep_tool_pairs, then 6)'
        # )
        # Reading a large artifact page by page cannot work once the pages
        # outnumber the tool pairs the history keeps: by page keep_pairs+1 the
        # first page is gone. After that many pages of one source this returns
        # the tool result to use instead of dispatching — a redirect to
        # artifact_grep / a script over the file — or nil.

        public_class_method def self.paging_redirect(opts = {})
          ledger = current
          return nil unless ledger && opts[:name].to_s == 'artifact_read'

          args = parse_args(args: opts[:args])
          source = page_source(args: args)
          row = ledger[:pages][source]
          limit = [(opts[:keep_pairs] || configured_keep_pairs || PAGE_RUN_LIMIT).to_i, 2].max
          return nil unless source && row && row[:count] >= limit && !row[:eof] && !row[:redirected]

          row[:redirected] = true
          JSON.generate(
            success: false,
            code: 'PAGING_LOOP',
            source: source,
            pages_read: row[:count],
            total_bytes: row[:total],
            error: "[pwn-ai] #{row[:count]} pages of #{source} have been read in this request (#{row[:total] || '?'} bytes total); " \
                   "pages before the last #{limit} have already left the context, so reading on by hand cannot build a complete picture. " \
                   'Extract exactly what you need with artifact_grep(pattern:) or a shell/python one-liner over the file (grep, jq, awk), ' \
                   'pass a larger length to artifact_read for one specific span, or record the finding you already have.',
            result: { stdout: '', stderr: "paging loop #{source}", exit: 1 }
          )
        rescue StandardError
          nil
        end

        # Supported Method Parameters::
        # PWN::AI::Agent::Progress.note_unmet!(
        #   unmet: 'required - Array of completion gaps from the last evidence check'
        # )

        public_class_method def self.note_unmet!(opts = {})
          ledger = current
          return unless ledger

          ledger[:unmet] = Array(opts[:unmet]).map(&:to_s).first(6)
          ledger
        end

        # Supported Method Parameters::
        # text = PWN::AI::Agent::Progress.block

        public_class_method def self.block
          ledger = current
          return nil unless ledger && ledger[:tools].values.sum.positive?

          lines = ["#{MARK} (host-verified ledger of THIS request so far; do not repeat finished steps):"]
          tools = ledger[:tools].sort_by { |_, n| -n }.map do |name, count|
            failed = ledger[:failed][name]
            failed.positive? ? "#{name}×#{count} (#{failed} failed)" : "#{name}×#{count}"
          end
          lines << "- tool calls: #{tools.join(' ')}"
          urls = ledger[:urls].to_a
          if urls.any?
            shown = urls.last(MAX_URLS)
            lines << "- URLs already requested (#{shown.length} of #{urls.length}): #{shown.join(' ')}"
          end
          lines << "- hosts touched: #{ledger[:hosts].to_a.join(' ')}" if ledger[:hosts].any?
          lines << "- files written: #{ledger[:written].to_a.last(MAX_PATHS).join(' ')}" if ledger[:written].any?
          lines << "- findings recorded: #{ledger[:findings]} · engagement: #{ledger[:engagement] || 'none'} · artifacts spilled: #{ledger[:artifacts]}"
          ledger[:drafts].each { |id, missing| lines << "- finding draft #{id} kept, still missing: #{missing.join(', ')}" }
          paged = ledger[:pages].select { |_, row| row[:count] >= PAGE_RUN_LIMIT }
          lines << "- paged by hand: #{paged.map { |src, row| "#{src}×#{row[:count]}" }.join(' ')} — use artifact_grep / a script, not more pages" if paged.any?
          lines << "- still unmet: #{ledger[:unmet].join(', ')}" if ledger[:unmet].any?
          nxt = next_step(ledger: ledger)
          lines << "- next: #{nxt}" if nxt
          text = lines.join("\n")
          text = "#{text.byteslice(0, MAX_BYTES - 24).to_s.scrub} … [ledger trimmed]" if text.bytesize > MAX_BYTES
          text
        end

        # Supported Method Parameters::
        # PWN::AI::Agent::Progress.inject!(
        #   messages: 'required - provider message Array (mutated in place)',
        #   min_calls: 'optional - only inject once this many tool calls happened (default 6)'
        # )

        public_class_method def self.inject!(opts = {})
          messages = opts[:messages]
          return messages unless messages.is_a?(Array)

          ledger = current
          messages.reject! { |m| m[:role].to_s == 'user' && m[:content].to_s.start_with?(MARK) }
          return messages unless ledger && ledger[:tools].values.sum >= (opts[:min_calls] || 6).to_i

          text = block
          return messages unless text

          at = messages.index { |m| m[:role].to_s == 'user' }
          return messages unless at

          messages.insert(at + 1, { role: 'user', content: text })
          messages
        end

        # Supported Method Parameters::
        # PWN::AI::Agent::Progress.trim_bounced_reply!(
        #   messages: 'required - provider message Array whose last entry is the bounced assistant reply',
        #   text: 'required - the reply text that failed the evidence check'
        # )

        public_class_method def self.trim_bounced_reply!(opts = {})
          messages = opts[:messages]
          text = opts[:text].to_s
          last = messages.is_a?(Array) ? messages.last : nil
          return unless last.is_a?(Hash) && last[:role].to_s == 'assistant' && Array(last[:tool_calls]).empty?
          return if text.length <= BOUNCED_REPLY_KEEP

          # The full text is in the request log; a 20 KB recap pinned for the
          # rest of the run only starves the context.
          messages[-1] = {
            role: 'assistant',
            content: "#{BOUNCED_REPLY_MARK}; #{text.length - BOUNCED_REPLY_KEEP} chars elided]\n#{text[0, BOUNCED_REPLY_KEEP]}"
          }
        end

        # Supported Method Parameters::
        # PWN::AI::Agent::Progress.reset!

        public_class_method def self.reset!
          Thread.current[:pwn_progress] = nil
          self
        end

        private_class_method def self.parse_args(opts = {})
          args = opts[:args]
          args = JSON.parse(args) if args.is_a?(String) && args.strip.start_with?('{')
          args.is_a?(Hash) ? args : {}
        rescue JSON::ParserError
          { raw: opts[:args].to_s }
        end

        private_class_method def self.success?(opts = {})
          result = opts[:result].to_s
          return false if result.empty?

          parsed = JSON.parse(result)
          return !parsed['success'].eql?(false) && parsed['error'].nil? if parsed.is_a?(Hash)

          true
        rescue JSON::ParserError
          !result.match?(/\A\s*(?:error|Error|\[pwn-ai\] Not executed)/)
        end

        private_class_method def self.note_writes!(opts = {})
          ledger = opts[:ledger]
          args = opts[:args]
          return unless opts[:ok]

          %i[path dir_path output out_path dest].each do |key|
            value = args[key] || args[key.to_s]
            ledger[:written] << value.to_s if value.to_s.start_with?('/')
          end
          return unless %w[shell job_run pwn_eval].include?(opts[:name]) && opts[:blob].match?(WRITE_RX)

          opts[:blob].scan(PATH_RX).each { |path| ledger[:written] << path }
        end

        # Only a recorded row (it carries claimed_severity) counts as a finding;
        # a query, an export or an incomplete payload does not. Incomplete
        # payloads are kept host-side as drafts, so the ledger names what each
        # one still lacks instead of letting the model hunt for lost findings.
        private_class_method def self.note_findings!(opts = {})
          ledger = opts[:ledger]
          return unless opts[:name] == 'finding_record'

          result = opts[:result].to_s
          if result.include?('"code":"FINDING_INCOMPLETE"')
            parsed = JSON.parse(result)
            ledger[:drafts][parsed['draft_id'].to_s] = Array(parsed['missing']).map(&:to_s) + Array(parsed['invalid']&.keys).map(&:to_s)
          elsif opts[:ok] && result.include?('"claimed_severity"')
            ledger[:findings] += 1
            ledger[:drafts].delete_if { |id, _| result.include?(id) }
          end
        rescue JSON::ParserError
          nil
        end

        private_class_method def self.configured_keep_pairs
          value = PWN::Config::Env.dig(:ai, :agent, :history_keep_tool_pairs) if defined?(PWN::Config::Env)
          value.to_i.positive? ? value.to_i : nil
        rescue StandardError
          nil
        end

        private_class_method def self.page_source(opts = {})
          args = opts[:args]
          source = args[:handle] || args['handle'] || args[:path] || args['path']
          source.to_s.empty? ? nil : source.to_s
        end

        # Pages of one source read so far; an artifact_grep over the same
        # source means the model switched strategy, so the count restarts.
        private_class_method def self.note_pages!(opts = {})
          ledger = opts[:ledger]
          source = page_source(args: opts[:args])
          return unless source

          case opts[:name]
          when 'artifact_grep'
            ledger[:pages].delete(source)
          when 'artifact_read'
            return unless opts[:ok] && !opts[:result].include?('"code":"PAGING_LOOP"')

            parsed = JSON.parse(opts[:result])
            parsed = {} unless parsed.is_a?(Hash)
            page = parsed['result'].is_a?(Hash) ? parsed['result'] : parsed
            row = (ledger[:pages][source] ||= { count: 0, total: nil, eof: false, redirected: false })
            row[:count] += 1
            row[:total] = page['total_bytes'] if page['total_bytes']
            row[:eof] = page['eof'] == true
          end
        rescue JSON::ParserError
          nil
        end

        private_class_method def self.next_step(opts = {})
          ledger = opts[:ledger]
          total = ledger[:tools].values.sum
          deliverable = ledger[:unmet].find { |row| row.start_with?('deliverable_missing:') }&.split(':', 2)&.last
          if ledger[:drafts].any?
            id, missing = ledger[:drafts].first
            return "finish finding draft #{id}: finding_record(op: 'record', id: '#{id}', #{missing.join(', ')}) — nothing else is needed again"
          end
          if ledger[:findings].zero? && total >= 12 && ledger[:request].match?(/vulnerab|pentest|exploit|assess|audit|security|bug|cve/i)
            tail = deliverable ? " then finding_report(format: 'pdf', path: '#{deliverable}')" : ''
            return "record each issue you have already confirmed with finding_record (evidence = the exact request/response), verify it, #{tail.strip}".sub(/, \z/, '.')
          end
          return "write #{deliverable} now (finding_report with format/path, or the tool that produces it)" if deliverable

          nil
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
            # Start (or clear) the host-owned progress ledger for the request on this thread.
            ledger = #{self}.begin!(
              request: 'required - original request text'
            )

            # Return the ledger Hash for this thread (nil outside a mission).
            ledger = #{self}.current

            # Record one tool dispatch: counts, URLs and hosts from the args, files written, findings, artifacts, engagement state.
            #{self}.note!(
              name: 'required - tool name that ran',
              args: 'required - tool arguments (Hash, or the provider JSON string)',
              result: 'required - raw tool result string'
            )

            # Remember the gaps the last completion check reported so the block can name them.
            #{self}.note_unmet!(
              unmet: 'required - Array of completion gaps from the last evidence check'
            )

            # Render the PROGRESS block (nil until a tool ran); at most #{MAX_BYTES} bytes.
            text = #{self}.block

            # Replace any earlier PROGRESS message and insert a fresh one after the request once min_calls tools ran.
            #{self}.inject!(
              messages: 'required - provider message Array (mutated in place)',
              min_calls: 'optional - only inject once this many tool calls happened (default 6)'
            )

            # The tool result to return instead of dispatching an artifact_read that would only page further through a source the history can no longer hold, or nil.
            raw = #{self}.paging_redirect(
              name: 'required - tool about to run',
              args: 'required - its arguments (Hash, or the provider JSON string)',
              keep_pairs: 'optional - tool pairs the history keeps (default ai.agent.history_keep_tool_pairs, then 6)'
            )

            # Replace a long text-only reply that failed the evidence check with its head so it ages out of history.
            #{self}.trim_bounced_reply!(
              messages: 'required - provider message Array whose last entry is the bounced assistant reply',
              text: 'required - the reply text that failed the evidence check'
            )

            # Drop the ledger for this thread.
            #{self}.reset!

            # Print the AUTHOR(S) string for this module.
            #{self}.authors
          "
        end
      end
    end
  end
end
