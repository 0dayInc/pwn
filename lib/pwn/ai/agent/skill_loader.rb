# frozen_string_literal: true

module PWN
  module AI
    module Agent
      # Retrieval-augmented skills for a request. Before the first provider
      # hop the harness ranks every SKILL.md under ~/.pwn/skills against the
      # original operator request (lexical BM25 over name, description,
      # trigger lines, headings and the body head), loads the best procedure
      # skills and the best PWN module skills into a budgeted TASK SKILLS
      # prompt block, and records which skills rode along in the mission
      # ledger. Completed missions feed back as priors: a skill that keeps
      # riding on completions of requests like this one ranks up, one that
      # rides on failures ranks down and surfaces as an RSI review lesson.
      #
      # The loaded text is advisory procedure; the original operator request
      # stays the only goal and skills_recall / skill_view still work for
      # anything the budget trimmed.
      module SkillLoader
        STOPWORDS = %w[
          the and for with that this from into onto your you are not all any use using per via each
          when while then than them they have has had will shall must should can could would may might
          about above after again against also been before being below between both but did does doing
          down during few further here how its itself just more most off once only other our ours out
          over own same some such their there these those through too under until very was were what
          which who whom why ensure make sure please need needs application currently running hard
          requirement requirements save file report docker http https www com localhost
        ].freeze
        STRONG_WEIGHTS = { name: 6.0, description: 4.0, triggers: 3.0, headings: 1.5 }.freeze
        BODY_WEIGHT = 0.6
        BODY_HEAD = 6_000
        # A hit needs request words on the name/description/trigger lines: two
        # distinct ones, or one rare one. Body-only vocabulary overlap never
        # admits. Thresholds scale with the catalog: idf_max is the weight of a
        # word no other skill uses, so "rare" and "worth loading" mean the same
        # thing for six fixture skills and for 650 installed ones.
        MIN_STRONG_HITS = 2
        RARE_IDF_FACTOR = 0.5
        MIN_SCORE_FACTOR = 2.0
        RELATIVE_FLOOR = 0.3
        NEGATION_RX = /\b(no|not|never|without|don't|do not|avoid|except|excluding)\b/i
        # Words the offensive domain detector adds (at EXPANSION_WEIGHT of a
        # request word) so a request that names a target and "vulnerabilities"
        # reaches the pentest skills; web words only when the request points at
        # an HTTP surface.
        DOMAIN_VOCABULARY = {
          pentest: %w[penetration testing pentest vulnerability findings report],
          web: %w[web application owasp wstg http api],
          re: %w[reverse engineering binary disassembly decompile],
          fuzzing: %w[fuzz fuzzing crash triage corpus],
          exploitation: %w[exploit payload privilege escalation],
          reporting: %w[findings report severity evidence]
        }.freeze
        WEB_SURFACE_RX = %r{https?://|\bweb\b|\bapi\b|\burl\b|\bsite\b|\bportal\b|\bbrowser\b|\bhtml\b|\bendpoint}i
        EXPANSION_WEIGHT = 0.5
        PWN_SKILL_BOOST = 1.3
        # A module skill is an API card: its head says which PWN module to drive
        # from pwn_eval; the method list below it is what skill_view is for.
        MODULE_SHARE = 1_200
        PRIOR_MIN_ROWS = 2
        PRIOR_RANGE = (0.6..1.4)
        REVIEW_MIN_ROWS = 3
        REVIEW_DROP = 0.25
        SECTION_ORDER = [
          /\b(when|trigger|use this|applies)\b/i,
          /\b(procedure|workflow|steps?|method|approach|playbook|checklist)\b/i,
          /\b(tool|command|api|module)/i,
          /\b(verif|evidence|proof|report|deliverable)/i,
          /\b(pitfall|gotcha|mistake|lesson|feedback|anti)/i
        ].freeze

        @index = nil
        @index_key = nil
        @lock = Mutex.new

        # Supported Method Parameters::
        # hits = PWN::AI::Agent::SkillLoader.rank(
        #   request: 'required - original operator request text',
        #   limit: 'optional - hits to return across both kinds (default 8)',
        #   request_class: 'optional - mission class whose outcome priors reweight the hits',
        #   catalog: 'optional - skills Hash (default PWN::AI::Skills)'
        # )
        #
        # → Array of { name:, kind: :domain | :module, score:, lexical:, prior:, description: }
        #   ordered best first. Only hits above MIN_SCORE are returned.

        public_class_method def self.rank(opts = {})
          request = opts[:request].to_s
          parsed = query_tokens(request: request)
          query = parsed[:tokens]
          expanded = parsed[:expanded]
          return [] if query.empty?

          catalog = opts[:catalog] || default_catalog
          return [] unless catalog.is_a?(Hash) && !catalog.empty?

          docs = index(catalog: catalog)
          return [] if docs.empty?

          idf = idf_for(tokens: query.uniq, docs: docs)
          idf_max = Math.log(1.0 + ((docs.length + 0.5) / 0.5))
          priors = priors(request_class: opts[:request_class])
          offensive = !domain_classes(request: request).empty?
          hits = docs.filter_map do |doc|
            lexical = lexical_score(doc: doc, query: query, idf: idf, expanded: expanded, rare_idf: idf_max * RARE_IDF_FACTOR)
            next if lexical.nil?

            lexical *= PWN_SKILL_BOOST if offensive && doc[:pwn_skill]
            next if lexical < idf_max * MIN_SCORE_FACTOR

            prior = priors.fetch(doc[:name], 1.0)
            { name: doc[:name], kind: doc[:kind], score: (lexical * prior).round(3), lexical: lexical.round(3), prior: prior, description: doc[:description] }
          end
          hits = hits.sort_by { |hit| [-hit[:score], hit[:name]] }
          return [] if hits.empty?

          floor = hits.first[:score] * RELATIVE_FLOOR
          hits.select { |hit| hit[:score] >= floor }.first([(opts[:limit] || 8).to_i, 1].max)
        rescue StandardError
          []
        end

        # Supported Method Parameters::
        # loaded = PWN::AI::Agent::SkillLoader.load(
        #   request: 'required - original operator request text',
        #   budget_bytes: 'optional - total bytes for the block (default 20_000)',
        #   top_k: 'optional - procedure skills to load (default 3)',
        #   module_k: 'optional - PWN module skills to load (default 2)',
        #   request_class: 'optional - mission class for outcome priors',
        #   catalog: 'optional - skills Hash (default PWN::AI::Skills)'
        # )
        #
        # → { block: 'TASK SKILLS prompt text or empty', loaded: [names], trimmed: [names], hits: [...] }
        #   The names are also noted on the current thread for the mission ledger.

        public_class_method def self.load(opts = {})
          budget = [(opts[:budget_bytes] || 20_000).to_i, 1_200].max
          top_k = [(opts[:top_k] || 3).to_i, 0].max
          module_k = [(opts[:module_k] || 2).to_i, 0].max
          hits = rank(opts.merge(limit: 24))
          chosen = hits.select { |hit| hit[:kind] == :domain }.first(top_k) +
                   hits.select { |hit| hit[:kind] == :module }.first(module_k)
          return { block: '', loaded: [], trimmed: [], hits: hits } if chosen.empty?

          catalog = opts[:catalog] || default_catalog
          modules = chosen.count { |hit| hit[:kind] == :module }
          module_share = [MODULE_SHARE, budget / chosen.length].min
          domain_share = chosen.length == modules ? module_share : (budget - (modules * module_share)) / (chosen.length - modules)
          trimmed = []
          parts = chosen.map do |hit|
            meta = catalog[hit[:name].to_sym] || catalog[hit[:name]]
            body = skill_body(content: meta.is_a?(Hash) ? meta[:content].to_s : '')
            text, cut = fit_sections(body: body, budget: hit[:kind] == :module ? module_share : domain_share)
            trimmed << hit[:name] if cut
            tail = cut ? "\n  [trimmed: skills_recall / skill_view #{hit[:name]} for the rest]" : ''
            "  ## #{hit[:name]} (#{hit[:kind]}, match #{hit[:score].round}) — #{hit[:description]}\n#{indent(text: text)}#{tail}"
          end
          names = chosen.map { |hit| hit[:name] }
          note_loaded!(names: names)
          block = "TASK SKILLS (loaded for this request from ~/.pwn/skills; advisory procedure, the operator request stays the goal)\n" \
                  "#{parts.join("\n\n")}\n"
          { block: block, loaded: names, trimmed: trimmed, hits: hits }
        rescue StandardError
          { block: '', loaded: [], trimmed: [], hits: [] }
        end

        # Supported Method Parameters::
        # PWN::AI::Agent::SkillLoader.note_loaded!(
        #   names: 'required - skill names loaded for the current request'
        # )

        public_class_method def self.note_loaded!(opts = {})
          names = Array(opts[:names]).map(&:to_s).reject(&:empty?).uniq
          Thread.current[:pwn_skills_loaded] = names
          names
        end

        # Supported Method Parameters::
        # names = PWN::AI::Agent::SkillLoader.loaded

        public_class_method def self.loaded
          Array(Thread.current[:pwn_skills_loaded]).map(&:to_s)
        end

        # Supported Method Parameters::
        # PWN::AI::Agent::SkillLoader.reset!
        #
        # Forgets the per-request loaded list (mission start) and the in-process index.

        public_class_method def self.reset!
          Thread.current[:pwn_skills_loaded] = nil
          Thread.current[:pwn_task_skills] = nil
          @lock.synchronize do
            @index = nil
            @index_key = nil
          end
          self
        end

        # Supported Method Parameters::
        # priors = PWN::AI::Agent::SkillLoader.priors(
        #   request_class: 'required - mission class from the ledger (nil → no priors)'
        # )
        #
        # → { 'skill-name' => multiplier } from host-verified mission outcomes of
        #   that class: 1 + (skill completion rate − class completion rate),
        #   clamped to PRIOR_RANGE, only for skills loaded in PRIOR_MIN_ROWS+ missions.

        public_class_method def self.priors(opts = {})
          klass = opts[:request_class].to_s
          return {} if klass.empty? || !defined?(Metrics) || !Metrics.respond_to?(:missions)

          rows = Metrics.missions(request_class: klass).select { |row| [true, false].include?(row[:success]) }
          return {} if rows.empty?

          baseline = rows.count { |row| row[:success] == true }.to_f / rows.length
          usage = Hash.new { |h, k| h[k] = { n: 0, ok: 0 } }
          rows.each do |row|
            Array(row[:skills_loaded]).map(&:to_s).uniq.each do |name|
              usage[name][:n] += 1
              usage[name][:ok] += 1 if row[:success] == true
            end
          end
          usage.each_with_object({}) do |(name, stat), out|
            next if stat[:n] < PRIOR_MIN_ROWS

            out[name] = (1.0 + ((stat[:ok].to_f / stat[:n]) - baseline)).clamp(PRIOR_RANGE.begin, PRIOR_RANGE.end).round(3)
          end
        rescue StandardError
          {}
        end

        # Supported Method Parameters::
        # reviews = PWN::AI::Agent::SkillLoader.review_candidates(
        #   request_class: 'required - mission class to inspect'
        # )
        #
        # → [{ name:, n:, ok:, rate:, baseline: }] skills that rode along on
        #   REVIEW_MIN_ROWS+ missions of the class and completed at least
        #   REVIEW_DROP below the class rate: the RSI signal that a loaded
        #   procedure is not helping and should be reviewed with skills_update.

        public_class_method def self.review_candidates(opts = {})
          klass = opts[:request_class].to_s
          return [] if klass.empty? || !defined?(Metrics) || !Metrics.respond_to?(:missions)

          rows = Metrics.missions(request_class: klass).select { |row| [true, false].include?(row[:success]) }
          return [] if rows.length < REVIEW_MIN_ROWS

          baseline = rows.count { |row| row[:success] == true }.to_f / rows.length
          usage = Hash.new { |h, k| h[k] = { n: 0, ok: 0 } }
          rows.each do |row|
            Array(row[:skills_loaded]).map(&:to_s).uniq.each do |name|
              usage[name][:n] += 1
              usage[name][:ok] += 1 if row[:success] == true
            end
          end
          rows = usage.filter_map do |name, stat|
            next if stat[:n] < REVIEW_MIN_ROWS

            rate = stat[:ok].to_f / stat[:n]
            next if rate > baseline - REVIEW_DROP

            { name: name, n: stat[:n], ok: stat[:ok], rate: rate.round(3), baseline: baseline.round(3) }
          end
          rows.sort_by { |row| [row[:rate], row[:name]] }
        rescue StandardError
          []
        end

        # Supported Method Parameters::
        # words = PWN::AI::Agent::SkillLoader.tokens(
        #   text: 'required - text to tokenize'
        # )
        #
        # → lower-cased, stop-word-free, lightly stemmed tokens (3+ chars).

        public_class_method def self.tokens(opts = {})
          opts[:text].to_s.downcase.scan(/[a-z][a-z0-9+#]{2,}/).filter_map do |raw|
            next if STOPWORDS.include?(raw)

            stem(token: raw)
          end
        end

        # Supported Method Parameters::
        # words = PWN::AI::Agent::SkillLoader.query_tokens(
        #   request: 'required - original operator request text'
        # )
        #
        # → { tokens: [...], expanded: [...] }: request tokens minus the words
        #   of negated clauses ("ensure no source code is reviewed" must not
        #   retrieve code-review skills), plus the vocabulary of the offensive
        #   domain Registry detects for the request (listed under :expanded and
        #   scored at EXPANSION_WEIGHT) so "analyze X for vulnerabilities"
        #   reaches the pentest procedure skills.

        public_class_method def self.query_tokens(opts = {})
          request = opts[:request].to_s
          clauses = request.split(/[.;:()\n]+/)
          positive = []
          negated = []
          clauses.each do |clause|
            bucket = clause.match?(NEGATION_RX) ? negated : positive
            bucket.concat(tokens(text: clause))
          end
          query = positive.reject { |tok| negated.include?(tok) }
          classes = domain_classes(request: request)
          classes << :web if classes.include?(:pentest) && request.match?(WEB_SURFACE_RX)
          expansion = classes.flat_map { |klass| tokens(text: Array(DOMAIN_VOCABULARY[klass]).join(' ')) }
          expanded = expansion - query
          { tokens: query + expanded, expanded: expanded.uniq }
        end

        private_class_method def self.default_catalog
          return PWN::AI::Skills if defined?(PWN::AI::Skills) && PWN::AI::Skills.is_a?(Hash)

          {}
        end

        private_class_method def self.stem(opts = {})
          tok = opts[:token].to_s
          return tok if tok.length <= 3

          tok = tok.sub(/ies\z/, 'y') if tok.length > 4
          tok = tok.sub(/(ing|ed|es)\z/, '') if tok.length > 5
          tok = tok.sub(/s\z/, '') if tok.length >= 4 && !tok.end_with?('ss')
          tok
        end

        private_class_method def self.index(opts = {})
          catalog = opts[:catalog]
          key = [catalog.object_id, catalog.length]
          @lock.synchronize do
            return @index if @index && @index_key == key

            @index = catalog.filter_map { |name, meta| document(name: name.to_s, meta: meta) }
            @index_key = key
            @index
          end
        end

        private_class_method def self.document(opts = {})
          meta = opts[:meta]
          return nil unless meta.is_a?(Hash)

          name = opts[:name]
          content = meta[:content].to_s
          body = skill_body(content: content)
          fm = meta[:frontmatter].is_a?(Hash) ? meta[:frontmatter] : {}
          description = meta[:description].to_s
          description = fm['description'].to_s if description.empty?
          triggers = body.lines.grep(/\b(use when|when to use|trigger|applies when)\b/i).join(' ')
          headings = body.scan(/^#+\s*(.+)$/).flatten.join(' ')
          fields = {
            name: tally(tokens: tokens(text: name.tr('/_-', '   ')) + tokens(text: name.split('/').last.to_s.delete('_-'))),
            description: tally(tokens: tokens(text: description)),
            triggers: tally(tokens: tokens(text: triggers)),
            headings: tally(tokens: tokens(text: headings)),
            body: tally(tokens: tokens(text: body[0, BODY_HEAD]))
          }
          vocabulary = fields.values.flat_map(&:keys).uniq
          allowed = Array(meta[:allowed_tools] || fm['allowed-tools'] || fm['allowed_tools']).map(&:to_s)
          {
            name: name,
            kind: name.start_with?('pwn/') ? :module : :domain,
            description: description[0, 160],
            fields: fields,
            vocabulary: vocabulary,
            pwn_skill: name.start_with?('pwn/') || allowed.include?('pwn')
          }
        rescue StandardError
          nil
        end

        private_class_method def self.tally(opts = {})
          Array(opts[:tokens]).tally
        end

        private_class_method def self.idf_for(opts = {})
          docs = opts[:docs]
          total = docs.length.to_f
          opts[:tokens].to_h do |tok|
            df = docs.count { |doc| doc[:vocabulary].include?(tok) }
            [tok, Math.log(1.0 + ((total - df + 0.5) / (df + 0.5)))]
          end
        end

        # nil when the request words never land on the strong lines; otherwise
        # strong + body, where the body can at most double a strong match.
        private_class_method def self.lexical_score(opts = {})
          doc = opts[:doc]
          idf = opts[:idf]
          strong = 0.0
          body = 0.0
          strong_hits = 0
          rare_hit = false
          rare_idf = opts[:rare_idf].to_f
          expanded = Array(opts[:expanded])
          opts[:query].uniq.each do |tok|
            weight = idf[tok].to_f
            weight *= EXPANSION_WEIGHT if expanded.include?(tok)
            next if weight <= 0

            hit = false
            STRONG_WEIGHTS.each do |field, field_weight|
              tf = doc[:fields][field][tok].to_i
              next if tf.zero?

              strong += field_weight * weight * (tf / (tf + 1.2))
              hit = true
            end
            if hit
              strong_hits += 1
              rare_hit ||= weight >= rare_idf
            end
            tf = doc[:fields][:body][tok].to_i
            body += BODY_WEIGHT * weight * (tf / (tf + 1.2)) unless tf.zero?
          end
          return nil unless strong_hits >= MIN_STRONG_HITS || (strong_hits.positive? && rare_hit)

          (strong + [body, strong].min) * (1.0 + (0.15 * [strong_hits, 6].min))
        end

        private_class_method def self.domain_classes(opts = {})
          return [] unless defined?(Registry) && Registry.respond_to?(:domain_classes)

          Array(Registry.domain_classes(query: opts[:request]))
        rescue StandardError
          []
        end

        private_class_method def self.skill_body(opts = {})
          content = opts[:content].to_s
          body = content.sub(/\A---\s*\n.*?\n---\s*\n/m, '')
          body.strip
        end

        # Keep the sections a model acts on first (triggers, procedure,
        # tooling, verification, pitfalls) and cut at line boundaries.
        private_class_method def self.fit_sections(opts = {})
          body = opts[:body].to_s
          budget = opts[:budget].to_i
          return [body, false] if body.bytesize <= budget

          sections = body.split(/^(?=\#{1,3}\s)/)
          ordered = sections.each_with_index.sort_by do |section, idx|
            heading = section.lines.first.to_s
            rank = SECTION_ORDER.index { |rx| heading.match?(rx) } || SECTION_ORDER.length
            [idx.zero? ? -1 : rank, idx]
          end
          kept = []
          used = 0
          cut = false
          ordered.each do |section, idx|
            remaining = budget - used
            break if remaining <= 80

            if section.bytesize <= remaining
              kept << [idx, section]
              used += section.bytesize
            else
              slice = +''
              section.each_line do |line|
                break if slice.bytesize + line.bytesize > remaining

                slice << line
              end
              kept << [idx, slice] unless slice.strip.empty?
              used += slice.bytesize
              cut = true
            end
          end
          cut ||= kept.length < sections.length
          [kept.sort_by(&:first).map(&:last).join.strip, cut]
        end

        private_class_method def self.indent(opts = {})
          opts[:text].to_s.lines.map { |line| line.strip.empty? ? "\n" : "    #{line}" }.join
        end

        # Author(s):: 0day Inc. <support@0dayinc.com>

        public_class_method def self.authors
          "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
        end

        # Display Usage for this Module

        public_class_method def self.help
          puts "USAGE:
            # Rank every skill under ~/.pwn/skills against the request (lexical BM25 plus mission priors).
            hits = #{self}.rank(
              request: 'required - original operator request text',
              limit: 'optional - hits to return across both kinds (default 8)',
              request_class: 'optional - mission class whose outcome priors reweight the hits',
              catalog: 'optional - skills Hash (default PWN::AI::Skills)'
            )

            # Build the budgeted TASK SKILLS prompt block for the request and note the loaded names.
            loaded = #{self}.load(
              request: 'required - original operator request text',
              budget_bytes: 'optional - total bytes for the TASK SKILLS block (default 20_000)',
              top_k: 'optional - procedure skills to load (default 3)',
              module_k: 'optional - PWN module skills to load (default 2)',
              request_class: 'optional - mission class for outcome priors',
              catalog: 'optional - skills Hash (default PWN::AI::Skills)'
            )

            # Record the skill names loaded for the current request so the mission ledger can store them.
            #{self}.note_loaded!(
              names: 'required - skill names loaded for the current request'
            )

            # Skill names loaded for the current request on this thread.
            names = #{self}.loaded

            # Forget the per-request loaded list and the in-process index.
            #{self}.reset!

            # Per-skill weights from the mission ledger: above 1.0 rode on completions, below 1.0 on failures.
            priors = #{self}.priors(
              request_class: 'required - mission class from the ledger'
            )

            # Skills that keep riding on failed missions of the class while it completes without them.
            reviews = #{self}.review_candidates(
              request_class: 'required - mission class to inspect'
            )

            # Lower-cased, stop-word-free, lightly stemmed words of a text.
            words = #{self}.tokens(
              text: 'required - text to tokenize'
            )

            # Request words with negated clauses removed plus the domain vocabulary they imply.
            words = #{self}.query_tokens(
              request: 'required - original operator request text'
            )

            # Print the AUTHOR(S) string for this module.
            #{self}.authors
          "
        end
      end
    end
  end
end
