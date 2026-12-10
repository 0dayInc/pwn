# frozen_string_literal: true

require 'json'
require 'fileutils'
require 'time'
require 'digest'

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
        # One endpoint is one row however often it was requested, so a path
        # longer than this (an encoded payload) is cut, not listed in full.
        ENDPOINT_MAX = 80
        # The harness's own stores (spilled results, sessions, logs, the
        # findings store) are not work products of the request; the reports it
        # exports and the mission workspaces are.
        HARNESS_STATE_RX = %r{/\.pwn/(?!exports/|workspaces/)}
        # Calls into the harness's evidence stores quote hosts and URLs (a
        # scope, an affected asset, PoC steps) without sending anything.
        STORE_CALLS = %w[engagement_open engagement_close engagement_status finding_record finding_report chain_score progress_note].freeze
        # The completion gap for a report whose findings the host never saw
        # reproduced; the text after the colon carries the counts.
        ISSUE_UNMET = 'issue_work_unverified'
        ISSUE_IDS = 4
        # The history lines share what the decision lines leave of MAX_BYTES
        # by these percentages, and the decision lines never take the last
        # HISTORY_FLOOR bytes from them.
        HISTORY_SHARES = { tools: 12, endpoints: 30, hosts: 8, files: 18, remote: 6, deployed: 14, processes: 12 }.freeze
        HISTORY_FLOOR = 240
        PAGED_SHOWN = 3
        CLIP_MIN = 48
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
        # Attack surface the target itself published: the paths object of an
        # OpenAPI/Swagger document a call fetched (path keys begin with "/",
        # each holding its methods), or a plain list of quoted paths such as
        # grep leaves of one. Requested method+path pairs are matched against
        # it, so "100% coverage" is a count the host keeps, not a claim.
        SURFACE_PATH_RX = %r{"(/[^"\s\\]{1,160})"\s*:\s*\{}
        SURFACE_METHOD_RX = /"(get|post|put|delete|patch|head|options)"\s*:\s*\{/i
        # One quoted path per line (grep -o output, a JSON key list); a path
        # quoted inside markup (href="/css/x") or a static asset is not one.
        SURFACE_LIST_RX = %r{^\s*"(/[A-Za-z0-9_\-./{}:~]{2,160})"\s*,?\s*$}
        SURFACE_ASSET_RX = %r{\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|otf|html?|txt|xml|pdf)\z|\A//}i
        SURFACE_LIST_MIN = 3
        SURFACE_MAX = 400
        SURFACE_SHOWN = 8
        HTTP_METHODS = %w[GET POST PUT DELETE PATCH HEAD OPTIONS].freeze
        # A request that demands coverage of the surface ("100% test
        # coverage", "every endpoint", "all routes") gets a coverage clause.
        COVERAGE_RX = /\b(?:100\s*%|full|complete|total|exhaustive\w*|every|all)\b[^.\n]{0,40}\b(?:coverage|endpoints?|routes?|apis?|attack surface)\b|\bcoverage\b/i
        # Mission state beyond URLs. A remote shell or copy names a host as
        # surely as a URL does; a kill, a service restart or a background
        # launch is an effect on that host; a copy or redirect onto it is a
        # deployment. Each is one row, whatever the task is about.
        REMOTE_CLIENT_RX = /(?:\A|[\s;|&(])(?:sudo\s+(?:-n\s+)?)?(ssh|scp|sftp|rsync|mosh|telnet|nc|ncat|psql|mysql|redis-cli|smbclient|rpcclient|snmpwalk)\s+([^|;&\n]*)/
        REMOTE_VALUE_OPTS = /\A-(?:i|o|F|p|P|l|J|W|e|w|b|c|D|L|R|S|E|O|Q|B|I|m|g|U|h|d|a|n)\z/
        PROCESS_RX = /(?:\A|[\s;|&("'])(?:(sudo)\s+(?:-n\s+)?)?(kill|pkill|killall|systemctl|service|nohup|setsid|start-stop-daemon)\s+([^|;&\n"']*)/
        PROCESS_WRAPPERS = %w[nohup setsid sudo env exec time timeout stdbuf nice ionice].freeze
        INTERPRETER_RX = /\A(?:python[\d.]*|ruby|node|perl|bash|sh|zsh|php|pwsh|lua[\d.]*|java|mono|dotnet)\z/
        DEPLOY_REDIRECT_RX = %r{(?:\A|[\s;|&])(?:>>?|tee(?:\s+-a)?)\s*((?:/|~/)[^\s;|&'"<>]+)}
        REMOTE_HOST_MAX = 12
        DEPLOYED_MAX = 40
        PROCESSES_MAX = 60
        MEANING_OPS = %w[strategy milestone fact blocker].freeze
        MEANING_MAX = 240
        MILESTONES_MAX = 8
        FACTS_MAX = 12
        BLOCKERS_MAX = 6
        ENV_FACTS_MAX = 10
        # A failure line the model has now met twice is a fact about the
        # environment, not a thing to try a third time.
        ERROR_PROMOTE_AT = 2
        ERROR_LINE_MAX = 160
        REVIEW_AFTER_CALLS = 40
        MEANING_HINT_AFTER = 12
        REVIEW_MARK = '[pwn-ai] REVIEW'
        HANDOFF_MARK = '[pwn-ai] HANDOFF'
        MISSIONS_DIR = File.join(Dir.home, '.pwn', 'progress')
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
            session_id: opts[:session_id].to_s,
            tools: Hash.new(0),
            failed: Hash.new(0),
            endpoints: {},
            surface: {},
            surface_from: nil,
            seq: 0,
            hosts: Set.new,
            written: Set.new,
            # Effects beyond URLs: hosts reached by a remote shell or copy,
            # files put on them, processes started or stopped anywhere.
            remote_hosts: {},
            deployed: {},
            processes: [],
            # Meaning the model records through progress_note, checked
            # against the effects above; environment facts the host learns.
            meaning: { strategy: nil, milestones: [], facts: [], blockers: [] },
            environment: { facts: [], errors: Hash.new(0), lines: {} },
            marks: 0,
            last_mark_calls: 0,
            review_at: nil,
            findings: 0,
            drafts: {},
            pages: {},
            reports: {},
            artifacts: 0,
            engagement: nil,
            unmet: [],
            deliverables: request_deliverables(request: opts[:request].to_s),
            targets: request_targets(request: opts[:request].to_s),
            thinking: nil,
            task: { key: nil, decision: nil, rows: 0 },
            complete_batches: 0,
            final_hop: false,
            started: Process.clock_gettime(Process::CLOCK_MONOTONIC),
            # Wall clock the request began at, one second early: file
            # timestamps can lag Time.now by a clock tick.
            started_at: Time.at(Time.now.to_i - 1)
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
          note_targets!(ledger: ledger, blob: blob) if reached_target?(name: name, args: args, result: result)
          note_remote!(ledger: ledger, name: name, blob: blob, result: result, ok: ok) if %w[shell job_run pwn_eval].include?(name)
          note_surface!(ledger: ledger, name: name, blob: blob, result: result, ok: ok)
          note_writes!(ledger: ledger, name: name, args: args, blob: blob, result: result, ok: ok)
          note_findings!(ledger: ledger, name: name, args: args, result: result, ok: ok)
          note_reports!(ledger: ledger, name: name, args: args, result: result, ok: ok)
          note_pages!(ledger: ledger, name: name, args: args, result: result, ok: ok)
          note_error!(ledger: ledger, name: name, result: result) unless ok
          ledger[:artifacts] += 1 if result.include?('"artifact"') && result.include?('"handle"')
          ledger[:engagement] = args[:name] || args['name'] || ledger[:engagement] || 'open' if name == 'engagement_open' && ok
          ledger[:engagement] = nil if name == 'engagement_close' && ok
          mark!(ledger: ledger)
          persist!(ledger: ledger)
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
          limit = [(opts[:keep_pairs] || PAGE_RUN_LIMIT).to_i, 2].max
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

          head = "#{MARK} (host-verified ledger of THIS request so far; do not repeat finished steps):"
          # What decides the next step is kept whole and stays last; what was
          # already done shares the bytes that are left and shrinks to counts.
          # A long run must never cost the model its checklist and next step.
          decisions = decision_lines(ledger: ledger, room: MAX_BYTES - head.bytesize - HISTORY_FLOOR)
          room = MAX_BYTES - head.bytesize - decisions.sum { |line| line.bytesize + 1 }
          ([head] + history_lines(ledger: ledger, room: room) + decisions).join("\n")
        end

        # Supported Method Parameters::
        # PWN::AI::Agent::Progress.inject!(
        #   messages: 'required - provider message Array (mutated in place)',
        #   min_calls: 'optional - only inject once this many tool calls happened (default 6); a ledger carrying environment facts or the model's own notes is shown from the first call'
        # )

        public_class_method def self.inject!(opts = {})
          messages = opts[:messages]
          return messages unless messages.is_a?(Array)

          ledger = current
          messages.reject! { |m| m[:role].to_s == 'user' && m[:content].to_s.start_with?(MARK) }
          return messages unless ledger && ledger[:tools].values.sum.positive?
          return messages unless ledger[:tools].values.sum >= (opts[:min_calls] || 6).to_i || standing_facts?(ledger: ledger)

          text = block
          return messages unless text

          at = messages.index { |m| m[:role].to_s == 'user' }
          return messages unless at

          messages.insert(at + 1, { role: 'user', content: text })
          messages
        end

        # Supported Method Parameters::
        # text = PWN::AI::Agent::Progress.tail_notice(
        #   min_calls: 'optional - only once this many tool calls happened (default 6); a ledger carrying environment facts or the model's own notes speaks sooner'
        # )
        # The PROGRESS block for the tail of the transcript, only when what
        # decides the next step (checklist, next, unmet, drafts, reports, the
        # model's own notes) changed since the last notice. Counters alone
        # never re-send it, so the prompt prefix stays stable between
        # compactions; the compaction summary carries the full block anyway.

        public_class_method def self.tail_notice(opts = {})
          ledger = current
          return nil unless ledger && ledger[:tools].values.sum.positive?
          return nil unless ledger[:tools].values.sum >= (opts[:min_calls] || 6).to_i || standing_facts?(ledger: ledger)

          signature = decision_signature(ledger: ledger)
          return nil if ledger[:notice_sig] == signature

          text = block
          return nil unless text

          ledger[:notice_sig] = signature
          text
        rescue StandardError
          nil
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
        # world: a deliverable is a non-empty file written since the request
        # began (absent, empty and 'older than this request' stay open), a
        # finding was recorded, the findings a rendered report lists were
        # reproduced (issue_work), a host the request names was probed, a gap
        # the last evidence check reported. Tool counts and words inside tool
        # results never close a clause.

        public_class_method def self.checklist
          ledger = current
          return [] unless ledger

          items = Array(ledger[:deliverables]).map do |path|
            state = deliverable_state(path: path, ledger: ledger)
            { label: "#{deliverable_kind(path: path)} #{path} #{state}", done: state == 'written' }
          end
          verdict = issue_work
          if ledger[:request].to_s.match?(PENTEST_RX)
            drafts = ledger[:drafts].size
            label = "findings recorded: #{ledger[:findings]}"
            label += " (#{drafts} draft#{'s' if drafts > 1} incomplete)" if drafts.positive?
            # A report of findings an earlier turn recorded and reproduced
            # satisfies the clause as surely as a finding recorded now.
            items << { label: label, done: ledger[:findings].positive? || (!verdict.nil? && verdict[:reproduced].positive?) }
          end
          items << { label: "reported findings reproduced: #{verdict[:reproduced]} of #{verdict[:reported]}", done: !verdict[:open] } if verdict && verdict[:live] && verdict[:reported].positive?
          map = coverage
          if map && ledger[:request].to_s.match?(COVERAGE_RX)
            # The request asked for coverage: the published surface, not
            # the model's own count of what it tested, decides the clause.
            items << { label: "surface covered: #{map[:covered]} of #{map[:total]} (#{map[:missing].length} untested)", done: map[:missing].empty? }
          end
          Array(ledger[:targets]).each do |host|
            probed = ledger[:hosts].any? { |seen| seen.to_s.sub(/:\d+\z/, '') == host }
            items << { label: "#{host} #{probed ? 'probed' : 'not yet probed'}", done: probed }
          end
          open_unmet(ledger: ledger).each do |gap|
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
          return false unless open_unmet(ledger: ledger).empty?

          Array(ledger[:deliverables]).any? || ledger[:request].to_s.match?(PENTEST_RX)
        rescue StandardError
          false
        end

        # Supported Method Parameters::
        # verdict = PWN::AI::Agent::Progress.issue_work
        # => nil | { path: '/tmp/out/report.pdf', engagements: ['web'], reported: 8, reproduced: 0, pending: 8, ids: ['f1', 'f2'], live: true, open: true, unmet: 'issue_work_unverified:0 of 8 findings in /tmp/out/report.pdf reproduced (8 never executed)' }
        # The host's verdict on the findings this request reported, read from
        # the findings store and never from the request wording or the model's
        # prose. nil until finding_report rendered a report from recorded
        # findings in this request. reported counts the rows of the reported
        # engagement(s); reproduced those whose PoC the host saw succeed
        # (verification_status reproduced or still_open); pending those a
        # finding_record call claimed and nothing ever executed
        # (not_executed). live is true when this request probed a target the
        # request names or an asset a reported finding names. open (and the
        # unmet row the completion check adds) means live, nothing reproduced
        # and something pending: the report states claims as results. A
        # request that only renders a report from earlier work is never open,
        # and neither is a report whose every finding was executed.

        public_class_method def self.issue_work
          ledger = current
          return nil unless ledger && ledger[:reports].any? && defined?(PWN::Reports::Engagement)

          stamp = [issue_store_stamp, ledger[:reports].to_a, ledger[:hosts].length]
          cached = ledger[:issue_cache]
          return cached.last if cached && cached.first == stamp

          verdict = issue_verdict(ledger: ledger)
          ledger[:issue_cache] = [stamp, verdict]
          verdict
        rescue StandardError
          nil
        end

        # Supported Method Parameters::
        # map = PWN::AI::Agent::Progress.coverage
        # => nil | { base: '<scheme>://<host>', total: 31, covered: 12, missing: ['DELETE /api/User/{id}', 'GET /api/Transaction'], from: '<scheme>://<host>/swagger/v1/swagger.json' }
        # The host's count of the published surface this request has
        # exercised: every method+path pair an OpenAPI/Swagger document (or a
        # quoted path list) a call fetched declares, against the method+path
        # pairs the request actually sent to that base. nil until such a
        # document was seen. A template path ({id}) matches any one segment.
        # The model's prose never changes the count; only requests do.

        public_class_method def self.coverage
          ledger = current
          return nil unless ledger && ledger[:surface].any?

          base, rows = ledger[:surface].max_by { |_, paths| paths.length }
          requested = ledger[:endpoints][base] || {}
          # A literal path wins over a template: /api/User/GetUser is the
          # GetUser route, not an {id} of /api/User/{id}.
          literals = rows.keys.grep_v(TEMPLATE_RX).to_set { |path| path.downcase.chomp('/') }
          missing = []
          total = 0
          rows.each do |template, methods|
            rx = template_rx(template: template)
            templated = template.match?(TEMPLATE_RX)
            hits = requested.select { |path, _| path.match?(rx) && !(templated && literals.include?(path.downcase.chomp('/'))) }
            if methods.empty?
              total += 1
              missing << template if hits.empty?
              next
            end
            seen = hits.values.flat_map { |row| Array(row[2]) }
            methods.each do |method|
              total += 1
              missing << "#{method} #{template}" unless seen.include?(method)
            end
          end
          { base: base, total: total, covered: total - missing.length, missing: missing.sort, from: ledger[:surface_from] }
        rescue StandardError
          nil
        end

        # Supported Method Parameters::
        # rows = PWN::AI::Agent::Progress.note_meaning!(
        #   op: 'required - strategy | milestone | fact | blocker',
        #   text: 'required - one sentence the model wants the ledger to carry',
        #   evidence: 'optional - for a milestone: a host, path, pid, endpoint or URL the ledger has seen',
        #   resolved: 'optional - for a blocker: true clears an earlier blocker with the same text'
        # )
        # The model's own account of the mission, kept across compaction and
        # sessions: the strategy in force, milestones reached, facts learned,
        # blockers open. A milestone counts only when its evidence names an
        # effect this ledger recorded (a host reached, a file written or
        # deployed, a process acted on, an endpoint requested); otherwise it
        # is kept as a claim and rendered as one. Returns the meaning rows.

        public_class_method def self.note_meaning!(opts = {})
          ledger = current
          return nil unless ledger

          op = opts[:op].to_s.downcase
          text = opts[:text].to_s.gsub(/\s+/, ' ').strip[0, MEANING_MAX]
          raise ArgumentError, "unknown op #{op.inspect}: use strategy, milestone, fact or blocker" unless MEANING_OPS.include?(op)
          raise ArgumentError, 'text is required' if text.empty?

          meaning = ledger[:meaning]
          calls = ledger[:tools].values.sum
          case op
          when 'strategy'
            meaning[:strategy] = { text: text, at_calls: calls }
            ledger[:review_at] = nil
          when 'milestone'
            evidence = opts[:evidence].to_s.strip
            claim = evidence.empty? || !evidence_known?(ledger: ledger, evidence: evidence)
            meaning[:milestones] << { text: text, evidence: evidence, claim: claim, at_calls: calls }
            meaning[:milestones] = meaning[:milestones].last(MILESTONES_MAX)
          when 'fact'
            meaning[:facts] << text unless meaning[:facts].include?(text)
            meaning[:facts] = meaning[:facts].last(FACTS_MAX)
          when 'blocker'
            if opts[:resolved] == true || opts[:resolved].to_s == 'true'
              meaning[:blockers].reject! { |row| row.casecmp?(text) }
            else
              meaning[:blockers] << text unless meaning[:blockers].include?(text)
              meaning[:blockers] = meaning[:blockers].last(BLOCKERS_MAX)
            end
          end
          mark!(ledger: ledger, force: true)
          persist!(ledger: ledger)
          meaning
        end

        # Supported Method Parameters::
        # PWN::AI::Agent::Progress.note_environment!(
        #   facts: 'required - Array of host-known facts about where the tools run (writable roots, shell, timeouts, how to reach the operator's hosts)'
        # )
        # What the harness knows about its own sandbox, stated once so the
        # model does not rediscover it by failing.

        public_class_method def self.note_environment!(opts = {})
          ledger = current
          return nil unless ledger

          Array(opts[:facts]).map { |fact| fact.to_s.gsub(/\s+/, ' ').strip }.reject(&:empty?).each do |fact|
            ledger[:environment][:facts] << fact[0, MEANING_MAX] unless ledger[:environment][:facts].include?(fact[0, MEANING_MAX])
          end
          ledger[:environment][:facts] = ledger[:environment][:facts].last(ENV_FACTS_MAX)
          ledger[:environment]
        end

        # Supported Method Parameters::
        # notice = PWN::AI::Agent::Progress.review_notice!(
        #   messages: 'required - provider message Array (mutated in place)'
        # )
        # => nil | String
        # Progress is measured by marks: a milestone, fact or blocker the
        # model recorded, a file written or deployed, a host or endpoint
        # reached for the first time. After REVIEW_AFTER_CALLS tool calls
        # without one, one notice asks the model to restate its approach,
        # the evidence it is working and the cheaper alternative through
        # progress_note(op: 'strategy'); that call ends the stall. Nothing
        # is aborted and no budget is involved: only the task's own rate.

        public_class_method def self.review_notice!(opts = {})
          ledger = current
          return nil unless ledger

          calls = ledger[:tools].values.sum
          stalled = calls - ledger[:last_mark_calls].to_i
          return nil if stalled < REVIEW_AFTER_CALLS
          return nil if ledger[:review_at] && calls - ledger[:review_at] < REVIEW_AFTER_CALLS

          ledger[:review_at] = calls
          strategy = ledger[:meaning][:strategy]
          current_line = strategy ? " Strategy on record (call #{strategy[:at_calls]}): #{strategy[:text]}" : ' No strategy is on record.'
          notice = "#{REVIEW_MARK}: #{stalled} tool calls since the last milestone, new fact, file or host.#{current_line} " \
                   "Before the next action call progress_note(op: 'strategy', text: '<approach> | evidence it works: <what the ledger shows> | cheaper alternative: <path or none>'); " \
                   'if the alternative is shorter, take it.'
          messages = opts[:messages]
          if messages.is_a?(Array)
            messages.reject! { |m| m[:role].to_s == 'user' && m[:content].to_s.start_with?(REVIEW_MARK) }
            messages << { role: 'user', content: notice }
          end
          notice
        rescue StandardError
          nil
        end

        # Supported Method Parameters::
        # text = PWN::AI::Agent::Progress.handoff(
        #   error: 'optional - the exception that ended the run'
        # )
        # What the host can say for a run that ends without a final: the
        # request, what was done and where it left things (hosts, files,
        # deployed scripts, processes still running), the model's strategy,
        # milestones, facts and blockers, the error, and how to resume.

        public_class_method def self.handoff(opts = {})
          ledger = current
          return nil unless ledger

          error = opts[:error]
          cause = error ? " (#{error.class.name}: #{error.message.to_s[0, 200]})" : nil
          lines = ["#{HANDOFF_MARK}: this request ended without a final answer#{cause}."]
          lines << "request: #{ledger[:request].to_s[0, 400]}"
          lines << "work done: #{ledger[:tools].values.sum} tool calls (#{ledger[:failed].values.sum} failed)"
          lines << "hosts reached: #{ledger[:hosts].to_a.join(' ')}" if ledger[:hosts].any?
          ledger[:remote_hosts].each do |host, row|
            lines << "remote host #{host}: #{row[:tools].map { |tool, n| "#{tool}×#{n}" }.join(' ')}"
          end
          lines << "files written here: #{ledger[:written].to_a.last(12).reverse.join(' ')}" if ledger[:written].any?
          ledger[:deployed].each { |host, paths| lines << "deployed on #{host}: #{paths.to_a.last(12).reverse.join(' ')}" }
          running, stopped = ledger[:processes].partition { |row| row[:verb] == 'started' }
          lines << "processes started (may still be running): #{running.map { |row| "#{row[:target]} on #{row[:host]}" }.uniq.last(10).join(', ')}" if running.any?
          lines << "processes stopped: #{stopped.map { |row| "#{row[:verb]} #{row[:target]} on #{row[:host]}#{' (sudo)' if row[:sudo]}" }.uniq.last(10).join(', ')}" if stopped.any?
          meaning = ledger[:meaning]
          lines << "strategy: #{meaning[:strategy][:text]}" if meaning[:strategy]
          lines << "milestones: #{meaning[:milestones].map { |row| row[:claim] ? "#{row[:text]} (claimed)" : row[:text] }.join(' · ')}" if meaning[:milestones].any?
          facts = meaning[:facts] + ledger[:environment][:facts]
          lines << "facts: #{facts.join(' · ')}" if facts.any?
          lines << "blockers: #{meaning[:blockers].join(' · ')}" if meaning[:blockers].any?
          items = checklist
          lines << "checklist: #{items.map { |item| "#{item[:done] ? 'done' : 'open'}: #{item[:label]}" }.join(' · ')}" if items.any?
          lines << "resume: say \"continue\" in this session; the ledger is at #{mission_path(ledger: ledger) || 'memory only'}"
          lines.join("\n")
        rescue StandardError
          nil
        end

        # Supported Method Parameters::
        # ledger = PWN::AI::Agent::Progress.resume_from!(
        #   session_id: 'required - session whose persisted ledger carries the meaning and environment to restore'
        # )
        # A continued request starts with the last run's strategy,
        # milestones, facts, blockers and environment facts instead of
        # rediscovering them; counts and effects start over.

        public_class_method def self.resume_from!(opts = {})
          ledger = current
          path = mission_path(session_id: opts[:session_id])
          return nil unless ledger && path && File.file?(path)

          saved = JSON.parse(File.read(path), symbolize_names: true)
          meaning = saved[:meaning] || {}
          ledger[:meaning][:strategy] = meaning[:strategy] if meaning[:strategy].is_a?(Hash)
          ledger[:meaning][:milestones] = Array(meaning[:milestones]).last(MILESTONES_MAX)
          ledger[:meaning][:facts] = Array(meaning[:facts]).last(FACTS_MAX)
          ledger[:meaning][:blockers] = Array(meaning[:blockers]).last(BLOCKERS_MAX)
          ledger[:environment][:facts] = Array(saved.dig(:environment, :facts)).last(ENV_FACTS_MAX)
          ledger
        rescue StandardError
          nil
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

        # A call reached a target only when something was sent: not a read of
        # a spilled result or a recall, not a call into the harness's evidence
        # stores (their arguments quote scopes and assets), and not a call the
        # harness refused before it ran.
        private_class_method def self.reached_target?(opts = {})
          name = opts[:name].to_s
          return false if STORE_CALLS.include?(name) || local_call?(name: name, args: opts[:args])

          !refused?(result: opts[:result])
        end

        LOCAL_EFFECTS = %i[read recall store].freeze

        private_class_method def self.local_call?(opts = {})
          return LOCAL_EFFECTS.include?(Dispatch.effect(name: opts[:name], args: opts[:args])) if defined?(Dispatch) && Dispatch.respond_to?(:effect)

          %w[artifact_read artifact_grep artifacts_get artifact_get job_tail memory_recall session_recall skills_recall sessions_view].include?(opts[:name].to_s)
        rescue StandardError
          false
        end

        private_class_method def self.refused?(opts = {})
          result = opts[:result].to_s
          return true if result.include?('[pwn-ai] Not executed')
          return Learning::Mistakes.harness_decision?(raw: result) if defined?(Learning::Mistakes) && Learning::Mistakes.respond_to?(:harness_decision?)

          result.include?('"checkpoint":true') || result.match?(/"code":"(?:SCOPE|ROE)_DENY"/)
        rescue StandardError
          false
        end

        # Every URL the call requested, as an endpoint (one row per
        # scheme://authority/path however often it was hit) plus the host.
        # A scanner or client aimed at a request target by bare address
        # (nmap -sV 10.0.0.9) probes it as surely as a URL does.
        private_class_method def self.note_targets!(opts = {})
          ledger = opts[:ledger]
          blob = opts[:blob].to_s
          command_requests(blob: blob).each do |url, method|
            base, authority, path = request_url(url: url)
            next unless base

            ledger[:seq] += 1
            row = ((ledger[:endpoints][base] ||= {})[path] ||= [0, 0, Set.new])
            row[0] += 1
            row[1] = ledger[:seq]
            (row[2] ||= Set.new) << method
            ledger[:hosts] << authority
          end
          Array(ledger[:targets]).each do |target|
            ledger[:hosts] << target if blob.match?(/(?<![\w.])#{Regexp.escape(target)}(?![\w.])/)
          end
        end

        # Hosts a remote client reached, files the call put on them and the
        # processes it started or stopped — on the remote host when the
        # command ran through a remote shell, else here. `SSH='ssh …'; $SSH
        # host` names the same host, so plain assignments are expanded first.
        private_class_method def self.note_remote!(opts = {})
          ledger = opts[:ledger]
          return unless opts[:ok]

          text = expand_assignments(text: opts[:blob])
          remote = remote_calls(text: text)
          host_of_blob = remote.first&.last || 'local'
          remote.each do |client, host|
            row = (ledger[:remote_hosts][host] ||= { calls: 0, tools: Hash.new(0), seq: 0 })
            break if ledger[:remote_hosts].length > REMOTE_HOST_MAX

            row[:calls] += 1
            row[:tools][client] += 1
            ledger[:seq] += 1
            row[:seq] = ledger[:seq]
            ledger[:hosts] << host
          end
          deployed_paths(text: text, remote: remote).each do |host, path|
            set = (ledger[:deployed][host] ||= Set.new)
            set << path if set.length < DEPLOYED_MAX
          end
          process_actions(text: text, host: host_of_blob).each do |row|
            ledger[:processes] << row
          end
          ledger[:processes] = ledger[:processes].last(PROCESSES_MAX)
        end

        # [[client, host], …] for every remote client in the text: the first
        # argument that is not an option (or an option's value) names the
        # host, as user@host, host:path or a bare name; a quoted remote
        # command ends the search.
        private_class_method def self.remote_calls(opts = {})
          calls = []
          opts[:text].to_s.scan(REMOTE_CLIENT_RX) do |client, tail|
            tokens = tail.to_s.strip.split(/\s+/)
            skip = false
            tokens.each do |tok|
              if skip
                skip = false
                next
              end
              if tok.start_with?('-')
                skip = tok.match?(REMOTE_VALUE_OPTS)
                next
              end
              break if tok.start_with?("'", '"', '<')

              host = remote_host(token: tok, copy: %w[scp rsync sftp].include?(client))
              next unless host

              calls << [client, host]
              break
            end
          end
          calls.uniq
        end

        private_class_method def self.remote_host(opts = {})
          tok = opts[:token].to_s
          return nil if tok.start_with?('$', '/', '.', '~')

          authority, path = tok.split(':', 2)
          # For a copy only user@host:path names the remote side; a bare
          # token is the local file. A remote shell takes the bare name.
          return nil if opts[:copy] && path.nil? && !tok.include?('@')

          host = authority.to_s.split('@').last.to_s.sub(/[,;)]+\z/, '')
          named = host.match?(/\A[A-Za-z0-9][A-Za-z0-9.-]*\z/) && host.match?(/[A-Za-z]/)
          return nil unless named || ipv4_host?(host: host)

          host.downcase
        end

        private_class_method def self.ipv4_host?(opts = {})
          opts[:host].to_s.match?(/\A(?:\d{1,3}\.){3}\d{1,3}\z/)
        end

        # Remote paths a call wrote: the destination of a copy, or a redirect
        # / tee inside a command that ran through a remote shell.
        private_class_method def self.deployed_paths(opts = {})
          text = opts[:text].to_s
          remote = Array(opts[:remote])
          rows = []
          text.scan(REMOTE_CLIENT_RX) do |client, tail|
            after = Regexp.last_match.end(0)
            tokens = tail.to_s.strip.split(/\s+/).reject { |tok| tok.start_with?('-') }
            if %w[scp rsync sftp].include?(client)
              dest = tokens.last.to_s
              host = remote_host(token: dest, copy: true)
              path = dest.split(':', 2).last.to_s
              rows << [host, path] if host && path.start_with?('/', '~')
            elsif client == 'ssh' && (shell_host = remote.find { |c, _| c == 'ssh' }&.last)
              tail.scan(DEPLOY_REDIRECT_RX) { |path| rows << [shell_host, path.first] }
              # `ssh host 'bash -s' << EOF … EOF`: the heredoc body that
              # follows is the remote command too.
              text[after..].to_s.scan(DEPLOY_REDIRECT_RX) { |path| rows << [shell_host, path.first] } if tail.match?(/<<-?\s*['"]?\w+/)
            end
          end
          rows.uniq
        end

        # Process control in the text: kill/pkill/killall targets, systemctl
        # and service verbs, nohup/setsid launches and `cmd &` background
        # starts, each attributed to the host the command ran on.
        private_class_method def self.process_actions(opts = {})
          text = opts[:text].to_s
          host = opts[:host].to_s
          rows = []
          text.scan(PROCESS_RX) do |sudo, verb, tail|
            args = tail.to_s.strip.split(/\s+/)
            case verb
            when 'kill', 'pkill', 'killall'
              target = args.reject { |a| a.start_with?('-') }.first(4).join(' ')
              rows << { host: host, verb: verb, target: target, sudo: !sudo.nil? } unless target.empty?
            when 'systemctl', 'service'
              words = args.reject { |a| a.start_with?('-') }
              action = words.find { |w| %w[stop start restart reload enable disable kill].include?(w) }
              unit = (words - [action]).first
              rows << { host: host, verb: "#{verb} #{action}", target: unit.to_s, sudo: !sudo.nil? } if action && unit
            when 'nohup', 'setsid', 'start-stop-daemon'
              target = program_label(words: args)
              rows << { host: host, verb: 'started', target: target, sudo: !sudo.nil? } unless target.empty?
            end
          end
          text.scan(/([^\s;|&"'][^;|&\n"']*?)\s+&(?!&)(?=[\s"')]|\z)/) do |segment|
            target = program_label(words: segment.first.to_s.strip.split(/\s+/))
            rows << { host: host, verb: 'started', target: target, sudo: segment.first.to_s.include?('sudo ') } unless target.empty?
          end
          rows.each { |row| row[:target] = row[:target].to_s[0, 60] }
          rows.uniq
        end

        # The program a launch names: past wrappers and assignments, the
        # script an interpreter runs rather than the interpreter.
        private_class_method def self.program_label(opts = {})
          words = Array(opts[:words]).drop_while { |tok| tok.include?('=') || PROCESS_WRAPPERS.include?(tok) || tok.start_with?('-') || tok.match?(/\A\d+[smh]?\z/) }
          head = File.basename(words.first.to_s)
          return '' if head.empty? || head.start_with?('/dev', '>', '<')

          if head.match?(INTERPRETER_RX)
            script = words.drop(1).find { |tok| !tok.start_with?('-') }
            return "#{head} #{File.basename(script)}" if script && !script.start_with?('<<')
          end
          head
        end

        private_class_method def self.expand_assignments(opts = {})
          text = opts[:text].to_s.dup
          text.scan(/(?:\A|[\s;&|])([A-Za-z_]\w*)=("[^"]*"|'[^']*'|[^\s;&|]+)/).each do |name, value|
            value = value.gsub(/\A["']|["']\z/, '')
            next if value.start_with?('$(', '`') || value.length > 300

            text = text.gsub(/\$\{#{Regexp.escape(name)}\}|\$#{Regexp.escape(name)}\b/, value)
          end
          text
        rescue StandardError
          opts[:text].to_s
        end

        # The first failure line of a result, with digit runs folded so one
        # message with varying numbers is one line; met ERROR_PROMOTE_AT
        # times it joins the environment facts the block always shows.
        private_class_method def self.note_error!(opts = {})
          ledger = opts[:ledger]
          return if refused?(result: opts[:result]) || STORE_CALLS.include?(opts[:name].to_s)

          line = failure_line(result: opts[:result])
          return if line.nil?

          key = line.gsub(/\d+/, '#').downcase
          env = ledger[:environment]
          env[:errors][key] += 1
          env[:lines][key] = line
          return if env[:errors][key] < ERROR_PROMOTE_AT

          fact = "repeated error ×#{env[:errors][key]}: #{line} — change the approach, not the retry"
          env[:facts].reject! { |row| row.include?(line) }
          env[:facts] << fact
          env[:facts] = env[:facts].last(ENV_FACTS_MAX)
        end

        private_class_method def self.failure_line(opts = {})
          parsed = JSON.parse(opts[:result].to_s)
          inner = parsed['result'].is_a?(Hash) ? parsed['result'] : parsed
          text = [inner['stderr'], inner['error'], parsed['error'], inner['stdout']].find { |value| value.is_a?(String) && !value.strip.empty? }
          return nil unless text

          line = text.gsub(/\e\[[\d;]*m/, '').lines.map(&:strip).find { |row| !row.empty? && !row.start_with?('Traceback') }
          return nil if line.nil? || line.length < 8

          line[0, ERROR_LINE_MAX]
        rescue JSON::ParserError
          nil
        end

        # A milestone's evidence must be something this ledger saw.
        private_class_method def self.evidence_known?(opts = {})
          ledger = opts[:ledger]
          evidence = opts[:evidence].to_s.downcase
          return true if ledger[:hosts].any? { |host| evidence.include?(host.to_s.downcase) }
          return true if ledger[:remote_hosts].keys.any? { |host| evidence.include?(host.to_s) }
          return true if ledger[:written].any? { |path| evidence.include?(path.to_s.downcase) || evidence.include?(File.basename(path.to_s).downcase) }
          return true if ledger[:deployed].values.any? { |paths| paths.any? { |path| evidence.include?(path.to_s.downcase) || evidence.include?(File.basename(path.to_s).downcase) } }
          return true if ledger[:processes].any? { |row| !row[:target].to_s.empty? && evidence.include?(row[:target].to_s.downcase) }
          return true if ledger[:endpoints].values.any? { |rows| rows.keys.any? { |path| path.length > 1 && evidence.include?(path.to_s.downcase) } }

          ledger[:reports].keys.any? { |path| evidence.include?(path.to_s.downcase) }
        end

        # Environment facts and the model's own notes are worth the block
        # from the first call: they are what stops the first repeat.
        private_class_method def self.standing_facts?(opts = {})
          ledger = opts[:ledger]
          meaning = ledger[:meaning] || {}
          ledger.dig(:environment, :facts).to_a.any? || !meaning[:strategy].nil? || meaning[:milestones].to_a.any? || meaning[:blockers].to_a.any?
        end

        # A mark is progress the host can see: a new host, endpoint, file,
        # deployment or process effect, or a meaning row from the model.
        private_class_method def self.mark!(opts = {})
          ledger = opts[:ledger]
          signature = [ledger[:hosts].length, ledger[:endpoints].values.sum(&:length), ledger[:written].length,
                       ledger[:deployed].values.sum(&:length), ledger[:processes].length, ledger[:findings], ledger[:reports].length]
          return unless opts[:force] || signature != ledger[:mark_signature]

          ledger[:mark_signature] = signature
          ledger[:marks] += 1
          ledger[:last_mark_calls] = ledger[:tools].values.sum
        end

        private_class_method def self.mission_path(opts = {})
          sid = opts[:session_id] || opts[:ledger]&.dig(:session_id)
          sid = Thread.current[:pwn_request_runtime]&.session_id if sid.to_s.empty? && Thread.current[:pwn_request_runtime].respond_to?(:session_id)
          return nil if sid.to_s.empty?

          File.join(MISSIONS_DIR, "#{sid.to_s.gsub(/[^\w.-]/, '_')}.json")
        rescue StandardError
          nil
        end

        # The ledger on disk after every call, so a run that dies keeps its
        # effects and meaning for the handoff and for `continue`.
        private_class_method def self.persist!(opts = {})
          ledger = opts[:ledger]
          path = mission_path(ledger: ledger)
          return unless path

          FileUtils.mkdir_p(File.dirname(path))
          row = {
            request: ledger[:request], session_id: ledger[:session_id], updated_at: Time.now.utc.iso8601,
            tools: ledger[:tools], failed: ledger[:failed], hosts: ledger[:hosts].to_a, written: ledger[:written].to_a,
            remote_hosts: ledger[:remote_hosts], deployed: ledger[:deployed].transform_values(&:to_a), processes: ledger[:processes],
            meaning: ledger[:meaning], environment: { facts: ledger[:environment][:facts], errors: ledger[:environment][:errors] },
            findings: ledger[:findings], reports: ledger[:reports].keys, targets: ledger[:targets], deliverables: ledger[:deliverables]
          }
          File.write(path, JSON.generate(row))
        rescue StandardError
          nil
        end

        # `B=<base URL>; curl "$B/api/x"` requests /api/x, not the bare
        # assignment: URL-valued variables are substituted into their
        # references and the assignment itself is dropped. A `for u in a b;
        # do … done` loop runs its body once per item: a URL naming the loop
        # variable fans out into one URL per item, any other URL in the body
        # counts once per item. Each URL carries the HTTP method its command
        # segment sends (curl -X/-d/-I/-T, requests.post, Net::HTTP::Put…).
        URL_TOKEN_RX = %r{https?://(?:[^\s"'`<>\\)\]\},]|\$\{\w+\})+}
        ASSIGN_RX = %r{(?:\A|[\s;&|(])([A-Za-z_]\w*)\s*=\s*(["']?)(https?://[^\s"'`;|&)]+)\2}
        LOOP_RX = /\bfor\s+([A-Za-z_]\w*)\s+in\s+([^;\n]+?)\s*(?:;|\n)\s*do\b(.*?)\bdone\b/m
        VAR_FANOUT = 60
        SEGMENT_RX = /[;|\n]|&&/
        METHOD_FLAG_RX = /(?:\s|\A)(?:-X|--request)[= ]*["']?([A-Za-z]+)/
        BODY_FLAG_RX = /(?:\s|\A)(?:-d|--data(?:-\w+)?|--json|-F|--form(?:-string)?|--post-data|--post-file|--body-data|--body-file)\b/
        CODE_METHOD_RX = /\.(get|post|put|delete|patch|head|options)\s*\(|method\s*[:=]>?\s*["']([A-Za-z]+)["']|Net::HTTP::(Get|Post|Put|Delete|Patch|Head|Options)\b/i

        private_class_method def self.command_urls(opts = {})
          command_requests(opts).map(&:first)
        end

        private_class_method def self.command_requests(opts = {})
          text = opts[:blob].to_s.dup
          vars = {}
          text.scan(ASSIGN_RX) { |name, _quote, url| vars[name] = url }
          text = text.gsub(ASSIGN_RX, ' ') if vars.any?
          vars.each do |name, url|
            escaped = Regexp.escape(name)
            text = text.gsub(/\$\{#{escaped}\}|\$#{escaped}(?!\w)|#\{#{escaped}\}|\{#{escaped}\}/, url)
            text = text.gsub(/\b#{escaped}\s*\+\s*(["'])/) { "#{Regexp.last_match(1)}#{url}" }
          end
          requests = []
          text = text.gsub(LOOP_RX) do
            name, items, body = Regexp.last_match.captures
            list = items.split.map { |item| item.gsub(/\A["']|["']\z/, '') }.first(VAR_FANOUT)
            list = [''] if list.empty?
            ref = /\$\{#{Regexp.escape(name)}\}|\$#{Regexp.escape(name)}(?!\w)/
            # The body runs once per item with the variable bound to it, in
            # the URL and in the method flag alike (`for m in GET PUT; do curl -X $m …`).
            list.each do |item|
              bound = body.gsub(ref, item)
              bound.to_enum(:scan, URL_TOKEN_RX).each do
                requests << [Regexp.last_match[0], segment_method(text: bound, at: Regexp.last_match.begin(0))]
              end
            end
            ' '
          end
          text.to_enum(:scan, URL_TOKEN_RX).each do
            requests << [Regexp.last_match[0], segment_method(text: text, at: Regexp.last_match.begin(0))]
          end
          requests.first(VAR_FANOUT * 4)
        end

        # The HTTP method the command segment around a URL sends: an explicit
        # -X/--request, -I (HEAD), -T (PUT), a body flag (POST), a client
        # library call (.post(, method: 'PUT', Net::HTTP::Delete); else GET.
        private_class_method def self.segment_method(opts = {})
          text = opts[:text].to_s
          at = opts[:at].to_i
          start = text.rindex(SEGMENT_RX, at)
          start = start ? start + 1 : 0
          stop = text.index(SEGMENT_RX, at) || text.length
          seg = text[start...stop].to_s
          explicit = seg[METHOD_FLAG_RX, 1].to_s.upcase
          return explicit if HTTP_METHODS.include?(explicit)
          return 'HEAD' if seg.match?(/(?:\s|\A)(?:-I|--head)\b/)
          return 'PUT' if seg.match?(/(?:\s|\A)(?:-T|--upload-file)\b/)
          return 'POST' if seg.match?(BODY_FLAG_RX)

          code = seg.match(CODE_METHOD_RX)
          method = code ? (code[1] || code[2] || code[3]).to_s.upcase : 'GET'
          HTTP_METHODS.include?(method) ? method : 'GET'
        end

        # [base, authority, path] for one requested URL: the token is cut at
        # shell syntax, credentials are dropped from the authority, a default
        # port is dropped (<host>:80 and <host> over http are one base), the path
        # stops at the query and is capped so an encoded payload is one row.
        private_class_method def self.request_url(opts = {})
          url = opts[:url].to_s.split(/[;|`]/, 2).first.to_s.sub(/[.,:&]+\z/, '')
          m = url.match(%r{\A(https?)://(?:[^/@\s]+@)?([A-Za-z0-9.-]+(?::\d+)?)(.*)\z})
          return nil unless m && m[2].match?(/[A-Za-z0-9]/)

          authority = m[2].sub(m[1] == 'https' ? /:443\z/ : /:80\z/, '')
          rest = m[3].to_s
          path = if rest.empty? || rest.start_with?('?', '#')
                   '/'
                 else
                   rest.split(/[?#]/, 2).first.to_s.squeeze('/')
                 end
          path = "#{path[0, ENDPOINT_MAX - 1]}…" if path.length > ENDPOINT_MAX
          ["#{m[1]}://#{authority}", authority, path]
        end

        # The surface a successful call brought back: path keys of an
        # OpenAPI/Swagger paths object with their methods, or a list of at
        # least SURFACE_LIST_MIN quoted paths (grep over such a document).
        # Strings nested in the tool result envelope are read unescaped, so a
        # document inside shell stdout or an artifact page counts. The store
        # tools quote paths (PoC steps, affected assets) without fetching.
        private_class_method def self.note_surface!(opts = {})
          ledger = opts[:ledger]
          return unless opts[:ok] && !STORE_CALLS.include?(opts[:name].to_s)

          result = opts[:result].to_s
          return unless result.include?('"/') || result.include?('\"/')

          found = {}
          result_strings(result: result).each { |text| found.merge!(surface_paths(text: text)) { |_, a, b| (a + b).uniq } }
          return if found.empty?

          base = surface_base(ledger: ledger, blob: opts[:blob])
          return unless base

          rows = (ledger[:surface][base] ||= {})
          found.each do |path, methods|
            break if rows.length >= SURFACE_MAX && !rows.key?(path)

            (rows[path] ||= []).concat(methods).uniq!
          end
          ledger[:surface_from] ||= opts[:blob].to_s[%r{https?://[^\s"'`<>]*(?:swagger|openapi|api-docs)[^\s"'`<>]*}i] || opts[:blob].to_s[PATH_RX] || opts[:name].to_s
        end

        private_class_method def self.surface_paths(opts = {})
          text = opts[:text].to_s
          found = {}
          matches = text.to_enum(:scan, SURFACE_PATH_RX).map { [Regexp.last_match[1], Regexp.last_match.begin(0), Regexp.last_match.end(0)] }
          matches.each_with_index do |(path, _, from), idx|
            to = matches[idx + 1] ? matches[idx + 1][1] : text.length
            window = text[from...to].to_s
            next if window.length > 200_000

            found[path] = window.scan(SURFACE_METHOD_RX).flatten.map(&:upcase).uniq
          end
          return found if found.any?

          listed = text.scan(SURFACE_LIST_RX).flatten.uniq.grep_v(SURFACE_ASSET_RX)
          listed.length >= SURFACE_LIST_MIN ? listed.to_h { |path| [path, []] } : {}
        end

        # The strings a tool result holds, unescaped: the raw text and every
        # String leaf of its JSON envelope (stdout, an artifact page, content).
        private_class_method def self.result_strings(opts = {})
          raw = opts[:result].to_s
          parsed = JSON.parse(raw)
          leaves = []
          walk = lambda do |node, depth|
            case node
            when String then leaves << node if node.include?('"/')
            when Hash then node.each_value { |v| walk.call(v, depth + 1) } if depth < 6
            when Array then node.each { |v| walk.call(v, depth + 1) } if depth < 6
            end
          end
          walk.call(parsed, 0)
          [raw] + leaves
        rescue JSON::ParserError
          [raw]
        end

        # The base the surface belongs to: the base of the URL the call
        # requested, else the base most requested so far, else the first
        # target the request names.
        private_class_method def self.surface_base(opts = {})
          ledger = opts[:ledger]
          url = command_urls(blob: opts[:blob]).first
          base = request_url(url: url)&.first if url
          base ||= ledger[:endpoints].max_by { |_, rows| rows.values.sum(&:first) }&.first
          return base if base

          target = Array(ledger[:targets]).first
          return nil unless target

          scheme = 'http'
          "#{scheme}://#{target}"
        end

        # /api/User/{id} matches /api/User/7 and /api/user/7/, nothing deeper.
        TEMPLATE_RX = /\{[^}]+\}|:[A-Za-z_]\w*/

        private_class_method def self.template_rx(opts = {})
          parts = opts[:template].to_s.split(/(\{[^}]+\}|:[A-Za-z_]\w*)/).map do |part|
            part.match?(TEMPLATE_RX) ? '[^/]+' : Regexp.escape(part)
          end
          Regexp.new("\\A#{parts.join}/?\\z", Regexp::IGNORECASE)
        end

        # Files written are the paths a successful call named that are now
        # non-empty regular files newer than this request; the harness's own
        # stores never count. Reads name files too, so a read of an old dump
        # does not make it "written".
        private_class_method def self.note_writes!(opts = {})
          ledger = opts[:ledger]
          args = opts[:args]
          return unless opts[:ok] && !local_call?(name: opts[:name], args: args)

          candidates = %i[path output out_path dest].filter_map do |key|
            value = (args[key] || args[key.to_s]).to_s
            value if value.start_with?('/')
          end
          candidates.concat(opts[:blob].to_s.scan(PATH_RX)) if %w[shell job_run pwn_eval].include?(opts[:name])
          page = result_page(result: opts[:result])
          candidates << page['path'].to_s if page['path'].to_s.start_with?('/')
          candidates.uniq.each do |path|
            ledger[:written] << path if fresh_file?(path: path, ledger: ledger) && !path.match?(HARNESS_STATE_RX)
          end
        end

        private_class_method def self.fresh_file?(opts = {})
          path = opts[:path].to_s
          return false unless File.file?(path) && File.size(path).positive?

          started = opts[:ledger][:started_at]
          started.nil? || File.mtime(path) >= started
        rescue StandardError
          false
        end

        private_class_method def self.deliverable_state(opts = {})
          path = opts[:path].to_s
          return 'absent' unless File.file?(path)
          return 'empty' if File.empty?(path)

          started = opts[:ledger][:started_at]
          return 'older than this request' if started && File.mtime(path) < started

          'written'
        rescue StandardError
          'absent'
        end

        private_class_method def self.result_page(opts = {})
          parsed = JSON.parse(opts[:result].to_s)
          return {} unless parsed.is_a?(Hash)

          parsed['result'].is_a?(Hash) ? parsed['result'] : parsed
        rescue JSON::ParserError
          {}
        end

        # A rendered report is the model's own statement that the findings it
        # lists are results. The ledger keeps which engagement each report
        # drew on so the completion check can judge those rows.
        private_class_method def self.note_reports!(opts = {})
          ledger = opts[:ledger]
          args = opts[:args].is_a?(Hash) ? opts[:args] : {}
          return unless opts[:name] == 'finding_report' && opts[:ok]

          format = (args[:format] || args['format']).to_s
          return if format == 'list' || (format.empty? && (args[:path] || args['path']).to_s.empty?)

          page = result_page(result: opts[:result])
          path = (page['path'] || args[:path] || args['path']).to_s
          return if path.empty?

          row = (ledger[:reports][path] ||= { renders: 0, findings: 0, sha256: nil, same: false, engagement: nil })
          row[:renders] += 1
          row[:same] = !row[:sha256].nil? && row[:sha256] == page['sha256']
          row[:sha256] = page['sha256'] if page['sha256']
          row[:findings] = page['findings'].to_i if page.key?('findings')
          row[:engagement] = (page['engagement'] || args[:engagement] || args['engagement'] || ledger[:engagement] || 'default').to_s
          ledger[:issue_cache] = nil
        end

        private_class_method def self.issue_store_stamp
          return nil unless defined?(PWN::Triage::Findings::FILE) && File.file?(PWN::Triage::Findings::FILE)

          [File.mtime(PWN::Triage::Findings::FILE).to_f, File.size(PWN::Triage::Findings::FILE)]
        rescue StandardError
          nil
        end

        REPRODUCED_STATUSES = %w[reproduced still_open].freeze
        PENDING_STATUSES = ['', 'not_executed'].freeze

        private_class_method def self.issue_verdict(opts = {})
          ledger = opts[:ledger]
          engagements = ledger[:reports].values.map { |row| row[:engagement].to_s }.reject(&:empty?).uniq
          rows = engagements.flat_map { |name| Array(PWN::Reports::Engagement.findings(engagement: name)) }
          rows = rows.uniq { |row| (row[:id] || row['id']).to_s }
          pending_rows = rows.select { |row| PENDING_STATUSES.include?(row_status(row: row)) }
          reproduced = rows.count { |row| REPRODUCED_STATUSES.include?(row_status(row: row)) }
          live = issue_work_live?(ledger: ledger, rows: rows)
          path = ledger[:reports].max_by { |_, row| row[:renders] }&.first.to_s
          open = live && rows.any? && reproduced.zero? && pending_rows.any?
          {
            path: path,
            engagements: engagements,
            reported: rows.length,
            reproduced: reproduced,
            pending: pending_rows.length,
            ids: pending_rows.first(ISSUE_IDS).map { |row| (row[:id] || row['id']).to_s },
            live: live,
            open: open,
            unmet: open ? "#{ISSUE_UNMET}:#{reproduced} of #{rows.length} findings in #{path} reproduced (#{pending_rows.length} never executed)" : nil
          }
        end

        private_class_method def self.row_status(opts = {})
          row = opts[:row]
          (row[:verification_status] || row['verification_status']).to_s
        end

        # Issue work is live when this request probed a target the request
        # names or a host a reported finding names; a request that only
        # renders a report from earlier work is not asked to reproduce it.
        private_class_method def self.issue_work_live?(opts = {})
          ledger = opts[:ledger]
          touched = ledger[:hosts].to_set { |host| host.to_s.sub(/:\d+\z/, '').downcase }
          return true if Array(ledger[:targets]).any? { |target| touched.include?(target.to_s.downcase) }

          Array(opts[:rows]).any? do |row|
            %i[affected_asset host target url].any? do |key|
              value = (row[key] || row[key.to_s]).to_s
              host = value[%r{\Ahttps?://(?:[^/@\s]+@)?([A-Za-z0-9.-]+)}, 1] || value[%r{\A([A-Za-z0-9.-]+)(?::\d+)?(?:/|\z)}, 1]
              host && touched.include?(host.downcase)
            end
          end
        end

        # The gaps the last evidence check reported, minus the ones the world
        # has since closed: a deliverable row whose file is now fresh, and an
        # issue-work row once a report exists (the live verdict replaces it).
        STALE_PATH_GAPS = %w[deliverable_missing artifact_missing empty_artifact artifact_mtime_before_session].freeze

        private_class_method def self.open_unmet(opts = {})
          ledger = opts[:ledger]
          Array(ledger[:unmet]).reject do |gap|
            key, _, detail = gap.to_s.partition(':')
            next ledger[:reports].any? if key == ISSUE_UNMET

            STALE_PATH_GAPS.include?(key) && fresh_file?(path: detail.strip, ledger: ledger)
          end
        end

        # What was already done, each line fitted to its share of the bytes
        # the decision lines left: counts and the most repeated endpoints
        # first, a "+N more" tail for the rest, never a cut through the lines
        # that decide the next step.
        private_class_method def self.history_lines(opts = {})
          ledger = opts[:ledger]
          room = opts[:room].to_i
          parts = history_parts(ledger: ledger)
          return [] if room <= 0 || parts.empty?

          need = parts.transform_values { |label, items| label.bytesize + items.sum { |item| item.bytesize + 1 } + 1 }
          shares = HISTORY_SHARES.values_at(*parts.keys).sum
          budget = parts.to_h { |key, _| [key, [room * HISTORY_SHARES[key] / shares, need[key]].min] }
          spare = room - budget.values.sum
          %i[endpoints deployed processes files hosts remote tools].each do |key|
            next unless parts[key] && spare.positive?

            extra = [need[key] - budget[key], spare].min
            next unless extra.positive?

            budget[key] += extra
            spare -= extra
          end
          %i[tools endpoints remote hosts deployed processes files].filter_map do |key|
            next unless parts[key]

            label, items = parts[key]
            fit_line(label: label, items: items, room: budget[key] - 1)
          end
        end

        private_class_method def self.history_parts(opts = {})
          ledger = opts[:ledger]
          parts = {}
          tools = ledger[:tools].sort_by { |_, n| -n }.map do |name, count|
            failed = ledger[:failed][name]
            failed.positive? ? "#{name}×#{count} (#{failed} failed)" : "#{name}×#{count}"
          end
          parts[:tools] = ['- tool calls:', tools] if tools.any?
          if ledger[:endpoints].any?
            primary, paths = ledger[:endpoints].max_by { |_, rows| rows.values.sum(&:first) }
            others = ledger[:endpoints].reject { |base, _| base == primary }
            items = paths.sort_by { |_, (count, seq)| [-count, -seq] }.map { |path, (count, _)| count > 1 ? "#{path}×#{count}" : path }
            items += others.flat_map { |base, rows| rows.sort_by { |_, (count, seq)| [-count, -seq] }.map { |path, (count, _)| count > 1 ? "#{base}#{path}×#{count}" : "#{base}#{path}" } }
            distinct = ledger[:endpoints].values.sum(&:length)
            parts[:endpoints] = ["- endpoints requested on #{primary} (#{distinct} distinct; most repeated first):", items]
          end
          parts[:hosts] = ['- hosts touched:', ledger[:hosts].to_a] if ledger[:hosts].any?
          if ledger[:remote_hosts].any?
            items = ledger[:remote_hosts].sort_by { |_, row| -row[:calls] }.map do |host, row|
              "#{host} (#{row[:tools].sort_by { |_, n| -n }.map { |client, n| "#{client}×#{n}" }.join(' ')})"
            end
            parts[:remote] = ['- remote hosts reached:', items]
          end
          if ledger[:deployed].any?
            items = ledger[:deployed].flat_map { |host, paths| paths.to_a.reverse.map { |path| "#{host}:#{path}" } }
            parts[:deployed] = ['- deployed on remote hosts (most recent first):', items]
          end
          if ledger[:processes].any?
            counts = Hash.new(0)
            ledger[:processes].each { |row| counts[[row[:host], row[:verb], row[:target], row[:sudo]]] += 1 }
            items = counts.sort_by { |(_, verb, _, _), n| [verb == 'started' ? 1 : 0, -n] }.map do |(host, verb, target, sudo), n|
              "[#{verb} #{target}#{" on #{host}" unless host == 'local'}#{' (sudo)' if sudo}#{"×#{n}" if n > 1}]"
            end
            parts[:processes] = ['- processes acted on (stopped first, then started):', items]
          end
          parts[:files] = ['- files written (most recent first):', ledger[:written].to_a.reverse] if ledger[:written].any?
          parts
        end

        # "label a b c +N more" within room bytes; nil when not even the label fits.
        private_class_method def self.fit_line(opts = {})
          label = opts[:label].to_s
          all = Array(opts[:items])
          items = all.first(MAX_URLS)
          room = opts[:room].to_i
          costs = items.map { |item| item.bytesize + 1 }
          shown = []
          used = label.bytesize
          items.each_with_index do |item, idx|
            rest = all.length - idx - 1
            # Keep room for a "+N more" tail unless listing the rest is cheaper.
            listing = all.length > items.length ? Float::INFINITY : costs[(idx + 1)..].sum
            reserve = rest.positive? ? [" +#{rest} more".bytesize, listing].min : 0
            break if used + costs[idx] + reserve > room

            shown << item
            used += costs[idx]
          end
          rest = all.length - shown.length
          tail = rest.positive? ? " +#{rest} more" : ''
          return nil if used + tail.bytesize > room

          "#{label} #{shown.join(' ')}".rstrip + tail
        end

        # The lines that decide what happens next, in display order; when
        # they do not all fit, the least decisive are clipped or dropped first
        # (paged, drafts, report, findings, unmet, checklist, next).
        private_class_method def self.decision_lines(opts = {})
          ledger = opts[:ledger]
          verdict = issue_work
          rows = [{ p: 3, text: "- findings recorded: #{ledger[:findings]} · engagement: #{ledger[:engagement] || 'none'} · artifacts spilled: #{ledger[:artifacts]}" }]
          rows << { p: 4, text: report_line(ledger: ledger, verdict: verdict) } if ledger[:reports].any?
          ledger[:drafts].each { |id, missing| rows << { p: 5, text: "- finding draft #{id} kept, still missing: #{missing.join(', ')}" } }
          paged = ledger[:pages].select { |_, row| row[:count] >= PAGE_RUN_LIMIT }
          if paged.any?
            shown = paged.sort_by { |_, row| -row[:count] }.first(PAGED_SHOWN).map { |src, row| "#{File.basename(src)}×#{row[:count]}" }
            more = paged.length > PAGED_SHOWN ? " +#{paged.length - PAGED_SHOWN} more" : ''
            rows << { p: 6, text: "- paged by hand: #{shown.join(' ')}#{more} — use artifact_grep / a script, not more pages" }
          end
          unmet = open_unmet(ledger: ledger)
          rows << { p: 2, text: "- still unmet: #{unmet.join(', ')}" } if unmet.any?
          rows << { p: 7, text: surface_line(map: coverage) } if coverage
          rows.concat(meaning_rows(ledger: ledger))
          items = checklist
          rows << { p: 1, text: "- checklist: #{items.map { |item| "#{item[:done] ? 'done' : 'open'}: #{item[:label]}" }.join(' · ')}" } if items.any?
          nxt = next_step(ledger: ledger, verdict: verdict)
          rows << { p: 0, text: "- next: #{nxt}" } if nxt
          fit_rows(rows: rows, room: opts[:room].to_i)
        end

        # What decides the next step, without the counters that move on every
        # call: the tail notice is re-sent only when this changes.
        private_class_method def self.decision_signature(opts = {})
          ledger = opts[:ledger]
          verdict = issue_work
          parts = [
            checklist.map { |item| "#{item[:done] ? 1 : 0}:#{item[:label]}" },
            next_step(ledger: ledger, verdict: verdict).to_s,
            open_unmet(ledger: ledger),
            ledger[:drafts].keys,
            ledger[:reports].keys,
            meaning_rows(ledger: ledger).map { |row| row[:text] }
          ]
          Digest::SHA256.hexdigest(JSON.generate(parts))[0, 16]
        end

        private_class_method def self.report_line(opts = {})
          ledger = opts[:ledger]
          verdict = opts[:verdict]
          reports = ledger[:reports].map do |path, row|
            same = row[:same] ? ' (identical to the previous render)' : ''
            "#{path}#{" ×#{row[:renders]}" if row[:renders] > 1}#{same} — #{row[:findings]} findings from engagement #{row[:engagement]}"
          end
          line = "- report rendered: #{reports.join('; ')}"
          line += "; #{verdict[:reproduced]} reproduced, #{verdict[:pending]} never executed" if verdict
          line
        end

        # The model's account and the environment facts, as decision rows:
        # the strategy and the environment are clipped last (they stop the
        # repeats), blockers next, milestones and facts first.
        private_class_method def self.meaning_rows(opts = {})
          ledger = opts[:ledger]
          meaning = ledger[:meaning]
          rows = []
          if (strategy = meaning[:strategy])
            rows << { p: 1, text: "- strategy (set at call #{strategy[:at_calls]}): #{strategy[:text]}" }
          end
          env = ledger[:environment][:facts]
          rows << { p: 2, text: "- environment: #{env.join(' · ')}" } if env.any?
          rows << { p: 2, text: "- blockers: #{meaning[:blockers].join(' · ')}" } if meaning[:blockers].any?
          if meaning[:milestones].any?
            items = meaning[:milestones].map { |row| row[:claim] ? "#{row[:text]} (claimed, no evidence on this ledger)" : row[:text] }
            rows << { p: 4, text: "- milestones: #{items.join(' · ')}" }
          end
          rows << { p: 4, text: "- facts: #{meaning[:facts].join(' · ')}" } if meaning[:facts].any?
          hint = meaning[:strategy].nil? && meaning[:milestones].empty? && ledger[:tools].values.sum >= MEANING_HINT_AFTER
          rows << { p: 8, text: "- no strategy or milestone on record: progress_note(op: 'strategy'|'milestone'|'fact'|'blocker', text:) keeps them across compaction" } if hint
          rows
        end

        # "- surface (31 method+path pairs from …/swagger.json): 12 probed, 19
        # untested: DELETE /api/User/{id} GET /api/Transaction +17 more"
        private_class_method def self.surface_line(opts = {})
          map = opts[:map]
          from = map[:from].to_s.sub(%r{\Ahttps?://[^/]+}, '')
          line = "- surface (#{map[:total]} method+path pairs from #{from}): #{map[:covered]} probed"
          return "#{line}, all of them" if map[:missing].empty?

          shown = map[:missing].first(SURFACE_SHOWN)
          more = map[:missing].length > SURFACE_SHOWN ? " +#{map[:missing].length - SURFACE_SHOWN} more" : ''
          "#{line}, #{map[:missing].length} untested: #{shown.join(' ')}#{more}"
        end

        private_class_method def self.fit_rows(opts = {})
          rows = Array(opts[:rows]).dup
          room = opts[:room].to_i
          total = -> { rows.sum { |row| row[:text].bytesize + 1 } }
          while rows.any? && total.call > room
            row, idx = rows.each_with_index.max_by { |r, i| [r[:p], i] }
            keep = row[:text].bytesize - (total.call - room) - ' …'.bytesize
            if keep >= CLIP_MIN
              rows[idx] = row.merge(text: "#{row[:text].byteslice(0, keep).to_s.scrub('').rstrip} …")
            else
              rows.delete_at(idx)
            end
          end
          rows.map { |row| row[:text] }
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

        # Hosts the request names: URL authorities, bare IPv4 literals, the
        # host of a user@host login, and a quoted or backticked name the
        # request calls a host, server, machine, box or target.
        REQUEST_HOST_CUE_RX = /\b(?:host|hostname|server|machine|box|target|device|node)\s+(?:named\s+|called\s+)?[`'"]([a-z0-9][a-z0-9.-]*)[`'"]/i
        REQUEST_LOGIN_RX = /\b[\w.+-]+@([a-z0-9][a-z0-9.-]*[a-z0-9])\b(?!\.[a-z]{2,}\b)/i

        private_class_method def self.request_targets(opts = {})
          request = opts[:request].to_s
          hosts = request.scan(TASK_TARGET_RX).filter_map do |authority, ip|
            host = (authority || ip).to_s.downcase.sub(/[.,;:]+\z/, '')
            host unless host.empty?
          end
          hosts += request.scan(REQUEST_HOST_CUE_RX).flatten.map(&:downcase)
          # alice@lab.test is an address; ops@node-a or ops@node-a.local is a login to a host.
          hosts += request.scan(REQUEST_LOGIN_RX).flatten.map(&:downcase).reject do |host|
            suffix = host[/\.([a-z]{2,})\z/i, 1]
            suffix && !%w[local lan internal home corp intranet localdomain].include?(suffix.downcase)
          end
          hosts.uniq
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
          verdict = opts[:verdict]
          total = ledger[:tools].values.sum
          deliverable = open_unmet(ledger: ledger).find { |row| row.start_with?('deliverable_missing:') }&.split(':', 2)&.last
          deliverable ||= Array(ledger[:deliverables]).find { |path| deliverable_state(path: path, ledger: ledger) != 'written' }
          if ledger[:drafts].any?
            id, missing = ledger[:drafts].first
            return "finish finding draft #{id}: finding_record(op: 'record', id: '#{id}', #{missing.join(', ')}) — nothing else is needed again"
          end
          if verdict && verdict[:open]
            ids = verdict[:ids].map { |id| "'#{id}'" }.join(', ')
            more = verdict[:pending] > verdict[:ids].length ? " and #{verdict[:pending] - verdict[:ids].length} more" : ''
            return "the report lists #{verdict[:reported]} findings none of which this host saw reproduced: run each PoC with finding_record(op: 'verify', id: <id>, kind: 'http' or 'script', impact: '<text the PoC output must contain>') for #{ids}#{more}, then re-render #{verdict[:path]}; a PoC that fails publishes that finding as info"
          end
          if ledger[:findings].zero? && (verdict.nil? || verdict[:reproduced].zero?) && total >= 12 && ledger[:request].match?(/vulnerab|pentest|exploit|assess|audit|security|bug|cve/i)
            tail = deliverable ? " then finding_report(format: 'pdf', path: '#{deliverable}')" : ''
            return "record each issue you have already confirmed with finding_record (evidence = the exact request/response), verify it, #{tail.strip}".sub(/, \z/, '.')
          end
          map = coverage
          if map && map[:missing].any? && ledger[:request].to_s.match?(COVERAGE_RX)
            shown = map[:missing].first(SURFACE_SHOWN).join(', ')
            more = map[:missing].length > SURFACE_SHOWN ? " and #{map[:missing].length - SURFACE_SHOWN} more" : ''
            tail = deliverable ? "; the request asks for coverage, so probe them before writing #{deliverable}" : ''
            return "#{map[:missing].length} of the #{map[:total]} published method+path pairs were never requested: #{shown}#{more}#{tail}"
          end
          no_surface = map.nil? && deliverable.nil? && total >= 12 && ledger[:request].to_s.match?(COVERAGE_RX) && ledger[:endpoints].any?
          return 'the request asks for coverage but no API description has been fetched: get the OpenAPI/Swagger document (swagger/v1/swagger.json, openapi.json, api-docs) or crawl the app so the surface is on this ledger' if no_surface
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
              request: 'required - original request text',
              session_id: 'optional - session the ledger is persisted under (~/.pwn/progress/<session_id>.json)'
            )

            # Return the ledger Hash for this thread (nil outside a mission).
            ledger = #{self}.current

            # Record one tool dispatch: counts, the endpoints and hosts the call reached, files it left on disk, findings, reports rendered, artifacts, engagement state.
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

            # Replace any earlier PROGRESS message and insert a fresh one after the request once min_calls tools ran (not on the hop path: the transcript is append-only).
            #{self}.inject!(
              messages: 'required - provider message Array (mutated in place)',
              min_calls: 'optional - only inject once this many tool calls happened (default 6)'
            )

            # The PROGRESS block for the tail of the transcript, only when what decides the next step changed since the last notice; nil otherwise.
            text = #{self}.tail_notice(
              min_calls: 'optional - only once this many tool calls happened (default 6); environment facts or progress_note entries speak sooner'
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

            # The host's verdict on the findings a report rendered in this request lists (nil until finding_report wrote one): reported, reproduced, pending counts, whether issue work is live and open, and the unmet row for the completion check.
            verdict = #{self}.issue_work

            # The published surface (OpenAPI/Swagger paths a call fetched) against the method+path pairs this request sent: base, total, covered, missing, from; nil until such a document was seen.
            map = #{self}.coverage

            # Record the model's own account of the mission (kept across compaction and sessions); a milestone counts only when its evidence names an effect on this ledger.
            rows = #{self}.note_meaning!(
              op: 'required - strategy | milestone | fact | blocker',
              text: 'required - one sentence the model wants the ledger to carry',
              evidence: 'optional - for a milestone: a host, path, pid, endpoint or URL the ledger has seen',
              resolved: 'optional - for a blocker: true clears an earlier blocker with the same text'
            )

            # State what the harness knows about its own sandbox once, so the model does not rediscover it by failing.
            #{self}.note_environment!(
              facts: 'required - Array of host-known facts about where the tools run (writable roots, shell, timeouts, how to reach the operator hosts)'
            )

            # After #{REVIEW_AFTER_CALLS} tool calls without a new milestone, fact, file or host, append one notice asking for the strategy through progress_note; nil otherwise.
            notice = #{self}.review_notice!(
              messages: 'required - provider message Array (mutated in place)'
            )

            # The host's handoff text for a run that ends without a final: work done, hosts, files, deployed scripts, processes, strategy, milestones, facts, blockers, checklist, how to resume.
            text = #{self}.handoff(
              error: 'optional - the exception that ended the run'
            )

            # Restore the persisted strategy, milestones, facts, blockers and environment facts of an earlier run of this session into the current ledger.
            ledger = #{self}.resume_from!(
              session_id: 'required - session whose persisted ledger carries the meaning and environment to restore'
            )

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
