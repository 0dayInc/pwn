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
        # Once every clause is satisfied the request itself says the work is
        # done ("once complete, write the report"): the first such batch gets
        # a notice asking for the final answer, and from FINAL_FORCE_AFTER
        # batches on, every FINAL_FORCE_EVERY-th one answers without tools.
        COMPLETE_MARK = '[pwn-ai] COMPLETE'
        FINAL_FORCE_AFTER = 3
        FINAL_FORCE_EVERY = 3
        # TASK row vocabulary. Hosts the request names (URL authorities and
        # bare IPv4 literals) become checklist clauses; a request that talks
        # about vulnerabilities gets a findings clause.
        TASK_TARGET_RX = %r{https?://(?:[^\s/@]+@)?([\w.-]+)|(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?![\w.])}
        PENTEST_RX = /vulnerab|pentest|exploit|assess|audit|security|bug|cve|finding|poc|attack/i
        SCANNER_RX = /\b(nmap|masscan|rustscan|sqlmap|nikto|nuclei|ffuf|gobuster|feroxbuster|dirb|wfuzz|hydra|wpscan|whatweb|wafw00f|enum4linux|smbmap|testssl(?:\.sh)?|amass|subfinder|httpx)\b/
        NET_CLIENT_RX = /\b(curl|wget|httpie|http|nc|ncat|netcat|openssl s_client|telnet)\b/
        SCRIPT_RX = /\A(?:sudo\s+)?(?:env\s+)?(python3?|ruby|node|perl|bash|sh|php|pwsh)\b/
        READ_RX = /\A(?:sudo\s+)?(cat|head|tail|less|more|wc|ls|find|stat|file|strings|xxd|hexdump|tree)\b/
        SEARCH_RX = /\A(?:sudo\s+)?(grep|rg|awk|jq|sed|cut|sort|uniq)\b/
        HOST_ARG_KEYS = %w[url host target path name query claim].freeze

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
            deliverables: request_deliverables(request: opts[:request].to_s),
            targets: request_targets(request: opts[:request].to_s),
            thinking: nil,
            task: { key: nil, decision: nil, rows: 0 },
            complete_batches: 0,
            final_hop: false,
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
          # A scanner or client aimed at a request target by bare address
          # (nmap -sV 10.0.0.9) probes it as surely as a URL does.
          Array(ledger[:targets]).each do |target|
            ledger[:hosts] << target if blob.match?(/(?<![\w.])#{Regexp.escape(target)}(?![\w.])/)
          end
          note_writes!(ledger: ledger, name: name, args: args, blob: blob, ok: ok)
          note_findings!(ledger: ledger, name: name, args: args, result: result, ok: ok)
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
          items = checklist
          lines << "- checklist: #{items.map { |item| "#{item[:done] ? 'done' : 'open'}: #{item[:label]}" }.join(' · ')}" if items.any?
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
        # PWN::AI::Agent::Progress.note_thinking!(
        #   text: 'required - thinking text the model returned on this hop'
        # )
        # The first sentence of the model's own thinking names what the next
        # batch is for better than a phrase derived from tool names does, so
        # the next TASK row leads with it.

        public_class_method def self.note_thinking!(opts = {})
          ledger = current
          return unless ledger

          text = opts[:text].to_s.gsub(/\s+/, ' ').strip
          ledger[:thinking] = text.empty? ? nil : text.split(/(?<=[.!?])\s+/, 2).first
          ledger
        end

        # Supported Method Parameters::
        # items = PWN::AI::Agent::Progress.checklist
        # => [{ label: 'PDF /tmp/report.pdf absent', done: false }, ...]
        # The clauses this request has to satisfy, each judged against the
        # world: a deliverable exists on disk, a finding was recorded, a host
        # the request names was probed, a gap the last evidence check reported.
        # Tool counts and words inside tool results never close a clause.

        public_class_method def self.checklist
          ledger = current
          return [] unless ledger

          items = Array(ledger[:deliverables]).map do |path|
            done = File.file?(path) || ledger[:written].include?(path)
            { label: "#{deliverable_kind(path: path)} #{path} #{done ? 'written' : 'absent'}", done: done }
          end
          if ledger[:request].to_s.match?(PENTEST_RX)
            drafts = ledger[:drafts].size
            label = "findings recorded: #{ledger[:findings]}"
            label += " (#{drafts} draft#{'s' if drafts > 1} incomplete)" if drafts.positive?
            items << { label: label, done: ledger[:findings].positive? }
          end
          Array(ledger[:targets]).each do |host|
            probed = ledger[:hosts].any? { |seen| seen.to_s.sub(/:\d+\z/, '') == host }
            items << { label: "#{host} #{probed ? 'probed' : 'not yet probed'}", done: probed }
          end
          ledger[:unmet].each do |gap|
            items << { label: "unmet: #{gap}", done: false } unless gap.start_with?('deliverable_missing:')
          end
          items
        rescue StandardError
          []
        end

        # Supported Method Parameters::
        # bool = PWN::AI::Agent::Progress.complete?
        # True once the request carries a deliverable or findings clause and
        # every clause is satisfied on the host with no gap left from the last
        # evidence check. A request with only host clauses never completes
        # here: the model, not the harness, decides when a probe is finished.

        public_class_method def self.complete?
          ledger = current
          return false unless ledger

          items = checklist
          return false if items.empty? || items.any? { |item| !item[:done] }
          return false unless Array(ledger[:unmet]).empty?

          Array(ledger[:deliverables]).any? || ledger[:request].to_s.match?(PENTEST_RX)
        rescue StandardError
          false
        end

        # Supported Method Parameters::
        # steer = PWN::AI::Agent::Progress.finish_steer!(
        #   messages: 'required - provider message Array (mutated in place)'
        # )
        # => nil | { notice: '[pwn-ai] COMPLETE ...', force_final: true|false, task_line: 'k/k done — … — redirected: COMPLETE: …' }
        # Called after every tool batch. Nothing happens while a clause is
        # open. The first batch that ran with every clause satisfied appends
        # one notice asking for the final answer; when the request names a
        # deliverable (writing it was the model's own completion claim), from
        # FINAL_FORCE_AFTER such batches on every FINAL_FORCE_EVERY-th marks
        # the ledger so the next hop answers without tools (take_final_hop!).
        # A clause reopening resets the count. The request's own clauses are
        # the only trigger: never a budget, an iteration count or words in a
        # tool result.

        public_class_method def self.finish_steer!(opts = {})
          ledger = current
          return nil unless ledger

          unless complete?
            ledger[:complete_batches] = 0
            return nil
          end
          count = ledger[:complete_batches] = ledger[:complete_batches].to_i + 1
          # Only a request with a deliverable is forced: writing it was the
          # model's own completion claim. An open-ended assessment gets the
          # notice once and keeps deciding for itself when it is finished.
          force = Array(ledger[:deliverables]).any? && count >= FINAL_FORCE_AFTER && ((count - FINAL_FORCE_AFTER) % FINAL_FORCE_EVERY).zero?
          return nil unless count == 1 || force

          labels = checklist.map { |item| item[:label] }.join(', ')
          notice = "#{COMPLETE_MARK}: every clause of the request is satisfied on this host — #{labels}. " \
                   'Write the final answer now: what was found, where the report is, how it was verified. ' \
                   'Do not open or re-scope engagements, re-run finished steps or rewrite the deliverable.'
          notice += ' This hop answers without tools.' if force
          messages = opts[:messages]
          if messages.is_a?(Array)
            messages.reject! { |m| m[:role].to_s == 'user' && m[:content].to_s.start_with?(COMPLETE_MARK) }
            messages << { role: 'user', content: notice }
          end
          ledger[:final_hop] = true if force
          reason = force ? 'all clauses satisfied; this hop answers without tools' : 'all clauses satisfied; final answer requested'
          { notice: notice, force_final: force, task_line: task_line(decision: JSON.generate(code: 'COMPLETE', error: reason)) }
        rescue StandardError
          nil
        end

        # Supported Method Parameters::
        # bool = PWN::AI::Agent::Progress.take_final_hop!
        # True once after finish_steer! marked the next hop to answer without
        # tools; the mark is consumed so only that one hop is affected.

        public_class_method def self.take_final_hop! # rubocop:disable Naming/PredicateMethod -- consumes the mark, so a bang name
          ledger = current
          return false unless ledger && ledger[:final_hop]

          ledger[:final_hop] = false
          true
        end

        # Supported Method Parameters::
        # line = PWN::AI::Agent::Progress.task_line(
        #   tools: 'optional - Array of {name:, args:} about to run (the batch the row describes)',
        #   decision: 'optional - raw result of a harness decision (SCOPE_DENY, ROE_DENY, FINDING_INCOMPLETE, PAGING_LOOP, checkpoint) that just redirected the model',
        #   final: 'optional - true for the closing row when the request ends'
        # )
        # => "0/3 done — PDF /tmp/report.pdf absent, findings recorded: 0, 127.0.0.1 not yet probed — now: HTTP requests to 127.0.0.1:5000 ×3"
        # The TASK row is rendered from this ledger and the batch, never from a
        # plan index or words in a tool result. It is returned only when the
        # checklist status or the kind of activity changed since the last row;
        # a harness decision and the closing row always print. A thinking
        # sentence noted for this hop leads the "now:" part once.

        public_class_method def self.task_line(opts = {})
          ledger = current
          return nil unless ledger

          tools = Array(opts[:tools]).map { |tool| normalize_tool(tool: tool) }.reject { |tool| tool[:name].empty? }
          return nil if tools.empty? && !opts[:decision] && !opts[:final]

          status = checklist_status(items: checklist)
          if opts[:final]
            counts = ledger[:tools].sort_by { |_, n| -n }.first(6).map { |name, n| "#{name}×#{n}" }
            now = "finished after #{ledger[:tools].values.sum} tool calls (#{counts.join(', ')})"
          elsif opts[:decision]
            # The same redirect for the same open clauses is one row, however
            # often the model walks into it; the TOOL/RESULT rows carry each hit.
            now = "redirected: #{decision_phrase(raw: opts[:decision])}"
            key = [status, now]
            return nil if key == ledger[:task][:decision]

            ledger[:task][:decision] = key
          else
            key = [status, activity_class(tools: tools)]
            return nil if key == ledger[:task][:key]

            ledger[:task][:key] = key
            thinking = ledger[:thinking]
            ledger[:thinking] = nil
            activity = activity_phrase(tools: tools, ledger: ledger)
            now = thinking ? "now: #{thinking} (#{activity})" : "now: #{activity}"
          end
          ledger[:task][:rows] += 1
          [status, now].compact.join(' — ')
        rescue StandardError
          nil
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
        # A recorded row is often large enough to be spilled to an artifact
        # with a truncated preview, so the count keys off the operation that
        # succeeded, never off a field that may have been cut from the text.
        RECORD_OPS = %w[record chain].freeze

        private_class_method def self.note_findings!(opts = {})
          ledger = opts[:ledger]
          return unless opts[:name] == 'finding_record'

          result = opts[:result].to_s
          args = opts[:args].is_a?(Hash) ? opts[:args] : {}
          op = (args[:op] || args['op']).to_s
          op = 'record' if op.empty?
          if result.include?('"code":"FINDING_INCOMPLETE"')
            parsed = JSON.parse(result)
            parsed = parsed['result'] if parsed['result'].is_a?(Hash)
            ledger[:drafts][parsed['draft_id'].to_s] = Array(parsed['missing']).map(&:to_s) + Array(parsed['invalid']&.keys).map(&:to_s)
          elsif opts[:ok] && RECORD_OPS.include?(op)
            ledger[:findings] += 1
            draft = (args[:id] || args['id']).to_s
            ledger[:drafts].delete_if { |id, _| id == draft || result.include?(id) }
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
            row[:page_bytes] = page['bytes'].to_i if page['bytes'].to_i.positive?
            row[:eof] = page['eof'] == true
          end
        rescue JSON::ParserError
          nil
        end

        # Files the request asks for, by the same rule the completion check
        # uses (TurnFinalizer.required_artifacts); bare absolute paths with an
        # extension when that helper is unavailable.
        private_class_method def self.request_deliverables(opts = {})
          request = opts[:request].to_s
          return [] if request.strip.empty?

          if defined?(TurnFinalizer) && TurnFinalizer.respond_to?(:required_artifacts)
            paths = Array(TurnFinalizer.required_artifacts(request: request)).map(&:to_s)
            return paths.reject(&:empty?).uniq if paths.any?
          end
          request.scan(PATH_RX).select { |path| File.extname(path).length.between?(2, 6) }.uniq
        rescue StandardError
          []
        end

        private_class_method def self.request_targets(opts = {})
          opts[:request].to_s.scan(TASK_TARGET_RX).filter_map do |authority, ip|
            host = (authority || ip).to_s.downcase.sub(/[.,;:]+\z/, '')
            host unless host.empty?
          end.uniq
        rescue StandardError
          []
        end

        private_class_method def self.deliverable_kind(opts = {})
          ext = File.extname(opts[:path].to_s).delete('.')
          ext.empty? ? 'file' : ext.upcase
        end

        private_class_method def self.normalize_tool(opts = {})
          tool = opts[:tool]
          case tool
          when Hash
            name = tool[:name] || tool['name'] || tool.dig(:function, :name) || tool.dig('function', 'name')
            args = tool[:args] || tool['args']
            args = tool.dig(:function, :arguments) || tool.dig('function', 'arguments') if args.nil?
            { name: name.to_s, args: parse_args(args: args) }
          else
            { name: tool.to_s, args: {} }
          end
        end

        private_class_method def self.checklist_status(opts = {})
          items = Array(opts[:items])
          return nil if items.empty?

          done = items.count { |item| item[:done] }
          shown = done == items.length ? items : items.reject { |item| item[:done] }
          "#{done}/#{items.length} done — #{shown.map { |item| item[:label] }.join(', ')}"
        end

        # One token per kind of work in the batch; page numbers, exact commands
        # and finding titles do not change the kind, so paging one file or
        # probing one API emits a single TASK row, not one per hop.
        private_class_method def self.activity_class(opts = {})
          Array(opts[:tools]).flat_map do |tool|
            args = tool[:args]
            case tool[:name]
            when 'shell', 'job_run' then shell_segments(command: shell_command(args: args)).map { |seg| segment_class(segment: seg) }
            when 'artifact_read' then "page:#{page_source(args: args)}"
            when 'artifact_grep' then "grep:#{page_source(args: args)}"
            when 'finding_record' then "finding:#{args[:op] || args['op'] || 'record'}"
            else tool[:name]
            end
          end.uniq.sort.join('|')
        end

        # "HTTP requests to a, b", "read x page 3/49, y page 1", "nikto against h" —
        # one clause per kind of work, targets merged across the batch.
        private_class_method def self.activity_phrase(opts = {})
          groups = {}
          Array(opts[:tools]).each do |tool|
            tool_phrases(tool: tool, ledger: opts[:ledger]).each { |kind, target| (groups[kind] ||= []) << target }
          end
          groups.map do |kind, targets|
            named = targets.compact.uniq
            next "#{kind} #{named.join(', ')}" if named.any?

            bare = kind.sub(/\s+(?:to|against|in|for|→)\z/, '')
            targets.length > 1 ? "#{bare} ×#{targets.length}" : bare
          end.join(', ')
        end

        private_class_method def self.shell_command(opts = {})
          args = opts[:args]
          (args[:command] || args['command'] || args[:cmd] || args['cmd'] || args.values.first).to_s.strip
        end

        SHELL_NOISE_RX = /\A(?:(?:cd|export|set|unset|echo|printf|mkdir|sleep|true|exit|pushd|popd)\b|[A-Za-z_]\w*=)/
        SHELL_FLOW_RX = /\A(?:done|fi|esac|then|else|do|elif|for\b.*|while\b.*|until\b.*|case\b.*|\{|\}|\(|\))\z/

        # The commands a shell string runs, in order: pipeline stages and
        # chained statements split outside quotes, heredoc bodies and line
        # continuations folded, loop keywords dropped, and cd/export/echo
        # feeders ignored when anything else is present.
        private_class_method def self.shell_segments(opts = {})
          text = opts[:command].to_s.gsub(/<<-?\s*['"]?(\w+)['"]?.*?^\s*\1\s*$/m, ' <<heredoc')
          text = text.gsub(/\\+[ \t]*\n/, ' ')
          # $B in `curl "$B/api"` names the host the operator reads, not the model's shorthand.
          text.scan(/(?:\A|[\s;&|])([A-Za-z_]\w*)=("[^"]*"|'[^']*'|[^\s;&|]+)/).each do |name, value|
            value = value.gsub(/\A["']|["']\z/, '')
            next if value.start_with?('$(', '`') || value.length > 200

            text = text.gsub(/\$\{#{Regexp.escape(name)}\}|\$#{Regexp.escape(name)}\b/, value)
          end
          text = text.gsub(/\b[A-Za-z_]\w*=\$\(/, '')
          parts = split_shell(text: text).filter_map do |seg|
            seg = seg.strip.gsub(/\s+/, ' ')
            seg = seg.sub(/\A(?:(?:do|then|else|if|elif|while|until|!)\s+)+/, '')
            seg = seg.sub(/\A(?:(?:sudo|env|time|nohup)\s+|[A-Za-z_]\w*=(?:"[^"]*"|'[^']*'|\S*)\s+)+/, '')
            seg unless seg.empty? || seg.match?(SHELL_FLOW_RX)
          end
          real = parts.grep_v(SHELL_NOISE_RX)
          real.empty? ? parts.first(1) : real
        end

        # Split at ; newline | || && outside single/double quotes.
        private_class_method def self.split_shell(opts = {})
          text = opts[:text].to_s
          segments = []
          buf = +''
          quote = nil
          i = 0
          while i < text.length
            ch = text[i]
            if quote
              buf << ch
              if ch == '\\' && quote == '"'
                buf << text[i + 1].to_s
                i += 1
              elsif ch == quote
                quote = nil
              end
            elsif ['"', "'"].include?(ch)
              quote = ch
              buf << ch
            elsif ch == '\\'
              buf << ch << text[i + 1].to_s
              i += 1
            elsif ch == "\n" || ch == ';' || ch == '|' || (ch == '&' && text[i + 1] == '&')
              segments << buf
              buf = +''
              i += 1 if text[i + 1] == ch && ch != "\n" && ch != ';'
            else
              buf << ch
            end
            i += 1
          end
          segments << buf
        end

        private_class_method def self.command_hosts(opts = {})
          cmd = opts[:command].to_s
          hosts = cmd.scan(URL_RX).filter_map { |url| url[%r{\Ahttps?://([^/?#]+)}, 1] }
          hosts = cmd.scan(/(?<![\w.$])(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?![\w.])/) if hosts.empty?
          hosts.uniq
        end

        private_class_method def self.segment_class(opts = {})
          seg = opts[:segment].to_s
          return "scan:#{Regexp.last_match(1)}" if seg.match(SCANNER_RX)
          return "http:#{command_hosts(command: seg).map { |h| h.sub(/:\d+\z/, '') }.uniq.sort.join(',')}" if seg.match?(NET_CLIENT_RX)
          return 'script' if seg.match?(SCRIPT_RX)
          return 'read' if seg.match?(READ_RX)
          return 'search' if seg.match?(SEARCH_RX)

          "run:#{seg.split.first}"
        end

        # [kind, target] pairs for one tool call: what it does and against
        # what. Hosts, file names and finding titles are named; commands and
        # code are not repeated (the TOOL row already carries them).
        private_class_method def self.tool_phrases(opts = {})
          tool = opts[:tool]
          args = tool[:args]
          case tool[:name]
          when 'shell', 'job_run'
            shell_segments(command: shell_command(args: args)).map { |seg| segment_phrase(segment: seg) }
          when 'artifact_read'
            source = page_source(args: args) || 'artifact'
            row = opts[:ledger][:pages][source] || {}
            per_page = row[:page_bytes].to_i
            per_page = (args[:length] || args['length']).to_i unless per_page.positive?
            offset = (args[:offset] || args['offset']).to_i
            page = per_page.positive? ? (offset / per_page) + 1 : row.fetch(:count, 0) + 1
            pages = per_page.positive? && row[:total] ? (row[:total].to_f / per_page).ceil : nil
            [['read', "#{File.basename(source)} page #{page}#{"/#{pages}" if pages}"]]
          when 'artifact_grep'
            pattern = %w[grep pattern regex query].filter_map { |key| args[key.to_sym] || args[key] }.first
            [['grep', "#{File.basename(page_source(args: args).to_s)} for #{pattern.to_s.inspect}"]]
          when 'finding_record'
            op = (args[:op] || args['op'] || 'record').to_s
            title = (args[:title] || args['title']).to_s
            return [["#{op} findings", nil]] unless op == 'record'

            [['record finding', title.empty? ? nil : "'#{title}'"]]
          when 'finding_report'
            [["write #{args[:format] || args['format'] || 'the'} report →", (args[:path] || args['path'] || 'report').to_s]]
          when 'engagement_open'
            scope = Array(args[:scope_domains] || args['scope_domains']) + Array(args[:scope_cidrs] || args['scope_cidrs'])
            [['open engagement', "#{args[:name] || args['name']}#{" (scope #{scope.join(' ')})" if scope.any?}"]]
          when /_recall\z/ then [['recall', (args[:query] || args['query']).to_s.inspect]]
          else
            target = HOST_ARG_KEYS.filter_map { |key| args[key.to_sym] || args[key] }.first
            [[tool[:name].tr('_', ' '), target.to_s.empty? ? nil : target.to_s]]
          end
        end

        private_class_method def self.segment_phrase(opts = {})
          seg = opts[:segment].to_s
          hosts = command_hosts(command: seg)
          target = hosts.any? ? hosts.join(', ') : nil
          return ["#{Regexp.last_match(1)} against", target] if seg.match(SCANNER_RX)
          return ['HTTP requests to', target] if seg.match?(NET_CLIENT_RX)
          return ["#{Regexp.last_match(1)} script", target && "against #{target}"] if seg.match(SCRIPT_RX)

          files = seg.scan(PATH_RX).uniq
          files = seg.split.drop(1).grep(%r{\A(?:~|/|\./)[\w./-]+\z}).uniq if files.empty?
          return ['write', files.any? ? files.join(', ') : nil] if seg.match?(/\A(?:tee|cp|mv|dd|install)\b/)
          return [files.any? ? 'read' : 'read files', files.any? ? files.join(', ') : nil] if seg.match?(READ_RX)
          return ["search with #{Regexp.last_match(1)}", files.any? ? "in #{files.join(', ')}" : nil] if seg.match(SEARCH_RX)

          ["run #{seg.split.first}", target]
        end

        # A harness decision names why the model was redirected, in the
        # harness's own words, so the TASK row carries the same reason the
        # tool result did. Hint lines appended after the JSON are ignored.
        private_class_method def self.decision_phrase(opts = {})
          raw = opts[:raw].to_s
          json = raw.each_line.map(&:strip).find { |line| line.start_with?('{') }
          parsed = json ? JSON.parse(json) : {}
          parsed = {} unless parsed.is_a?(Hash)
          code = parsed['code'].to_s
          error = parsed['error'].to_s
          case code
          when 'PAGING_LOOP'
            source = parsed['source'].to_s
            return "#{code}: #{error}" if source.empty?

            "paging loop on #{File.basename(source)} after #{parsed['pages_read']} pages → artifact_grep or a script over the file"
          when 'FINDING_INCOMPLETE'
            missing = Array(parsed['missing']).map(&:to_s) + Array(parsed['invalid']&.keys).map(&:to_s)
            "finding draft #{parsed['draft_id']} kept; still missing #{missing.join(', ')}"
          else
            return "checkpoint: #{error}" if parsed['checkpoint'] == true && code.empty?

            "#{code.empty? ? 'harness' : code}: #{error.empty? ? raw.lines.first.to_s.strip : error}"
          end
        rescue JSON::ParserError
          raw.lines.first.to_s.strip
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

            # Keep the first sentence of the model's thinking for this hop so the next TASK row leads with it.
            #{self}.note_thinking!(
              text: 'required - thinking text the model returned on this hop'
            )

            # The request's clauses judged against the world (deliverable on disk, findings recorded, named hosts probed, evidence-check gaps).
            items = #{self}.checklist

            # True once a request with a deliverable or findings clause has every clause satisfied and no evidence-check gap.
            done = #{self}.complete?

            # After a tool batch: when complete?, append the COMPLETE notice asking for the final answer (first time) and, for a request with a deliverable, from the #{FINAL_FORCE_AFTER}rd complete batch on every #{FINAL_FORCE_EVERY}rd mark the next hop to answer without tools; nil otherwise.
            steer = #{self}.finish_steer!(
              messages: 'required - provider message Array (mutated in place)'
            )

            # True once after finish_steer! marked the next hop to answer without tools; consumes the mark.
            final = #{self}.take_final_hop!

            # The TASK row for the operator: checklist status plus what this batch does; nil when nothing changed since the last row.
            line = #{self}.task_line(
              tools: 'optional - Array of {name:, args:} about to run (the batch the row describes)',
              decision: 'optional - raw result of a harness decision (SCOPE_DENY, ROE_DENY, FINDING_INCOMPLETE, PAGING_LOOP, checkpoint) that just redirected the model',
              final: 'optional - true for the closing row when the request ends'
            )

            # Print the AUTHOR(S) string for this module.
            #{self}.authors
          "
        end
      end
    end
  end
end
