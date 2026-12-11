# frozen_string_literal: true

require 'json'
require 'fileutils'
require 'tmpdir'
require 'time'
require 'securerandom'
require 'digest'
require 'zlib'
require 'shellwords'
require_relative '../redaction'

module PWN
  module AI
    # PWN::AI::Sessions provides session management for pwn-ai (and other drivers)
    # — list, resume, transcripts, and stats.
    # Sessions are stored as JSONL transcripts in ~/.pwn/sessions/ for durability
    # and easy search/append. pwn-ai agent mode auto-creates and appends to a
    # session on each activation.
    module Sessions
      autoload :Cleanup, 'pwn/ai/sessions/cleanup'
      autoload :Trace, 'pwn/ai/sessions/trace'
      SESSIONS_DIR = File.join(Dir.home, '.pwn', 'sessions')
      # Lean retention — pin gold/mistake refs; drop stubs and unreferenced age.
      RETAIN_DAYS = 30
      HOT_DAYS = 14
      MIN_STUB_BYTES = 200
      TOOL_CONTENT_MAX = 1_500
      ASSISTANT_CONTENT_MAX = 8_000
      COMPACT_SIZE_FLOOR = 100_000
      MAX_FILES = 400
      GOLD_MIN_SCORE = 0.6
      TITLE_WORD_MAX = 7
      METADATA_MUTEX = Mutex.new

      # A checked unlink can fail after earlier files have already disappeared.
      class PartialDeletion < IOError
        attr_reader :result

        def initialize(result)
          @result = result
          super('Session deletion interrupted; inspect the recovery ledger before retrying')
        end
      end

      SESSION_ID = /\A\d{8}_\d{6}_[0-9a-f]{8}\z/
      # Selectors follow writer-owned schemas only; never recurse through payloads.
      # :values is a documented map, :items an array, :path a session file path.
      DEPENDENCY_SCHEMAS = {
        %r{\A(?:learning\.jsonl|learning/disputed\.jsonl|policy_traj\.jsonl|open_goal\.json|jobs/[0-9a-f]{12}\.json)\z} => [['session_id']],
        /\Amistakes\.json\z/ => [[:values, 'sessions', :items], [:values, 'verified_sessions', :items]],
        /\Afindings\.jsonl\z/ => [['session_id'], ['evidence_paths', :items, :path], ['poc_artifacts', :items, :path]],
        %r{\Aswarm/[^/]+/personas\.json\z} => [[:values]],
        %r{\Aengagements/[^/]+/facts\.jsonl\z} => [['source_session']],
        # Legacy Findings allowed an empty engagement name (root evidence ledger).
        %r{\Aengagements/(?:[^/]+/)?evidence\.jsonl\z} => [['path', :path]],
        %r{\Aengagements/[^/]+/recon/observations\.jsonl\z} => [['evidence_path', :path]],
        %r{\Aartifacts/manifest\.jsonl\z} => [['session'], ['source_path', :path]],
        %r{\Aartifacts/[^/]+/index\.jsonl\z} => [['src', :path]],
        # These stores do not persist session links. In particular checkpoint
        # result, preference meta and solve data are arbitrary tool/model content.
        /\A(?:policy\.json|preferences\.jsonl|reward_sentinel\.json|skill_review\.jsonl|curriculum_kpi\.jsonl)\z/ => [],
        %r{\Aruns/[^/]+/checkpoints\.jsonl\z} => [],
        %r{\Amissions/[^/]+\.json\z} => [],
        %r{\Aswarm/[^/]+/(?:bus\.jsonl|solve\.json)\z} => [],
        %r{\Acurriculum/(?:models|cooldown)\.json\z} => [],
        %r{\Aengagements/[^/]+\.json\z} => [],
        %r{\Aengagements/[^/]+/(?:hosts\.json|scans/nmap-[^/]+\.json|binaries/[^/]+/facts\.json)\z} => [],
        %r{\Aartifacts/[^/]+/engagement-memory\.json\z} => []
      }.freeze

      # Preserve candidate records for machine callers; presentation belongs to REPL.
      class AmbiguousTitle < ArgumentError
        attr_reader :identifier, :candidates

        def initialize(identifier:, candidates:)
          @identifier = identifier
          @candidates = candidates
          super("Ambiguous session title; use an id: #{candidates.map { |row| row[:id] }.join(', ')}")
        end
      end

      # Supported Method Parameters::
      #   dir = PWN::AI::Sessions.sessions_dir
      public_class_method def self.sessions_dir(opts = {})
        FileUtils.mkdir_p(SESSIONS_DIR) unless opts[:read_only]
        SESSIONS_DIR
      end

      # Resolve housekeeping without ever replacing an existing lease inode.
      # Compact layout is enabled only by the offline, backed-up migration.
      # Supported Method Parameters::
      #   path = PWN::AI::Sessions.support_path(kind: :metadata, session_id: id)
      public_class_method def self.support_path(opts = {})
        id = opts[:session_id].to_s
        raise ArgumentError, 'Invalid session support identifier' if id.empty? || File.basename(id) != id || %w[. ..].include?(id) || id.include?("\0")

        folder, name = case opts[:kind]
                       when :metadata then ['metadata', "#{id}.meta.json"]
                       when :lease then ['leases', ".#{id}.cleanup.lock"]
                       when :owner then ['owners', ".activity-owner-#{id}.lock"]
                       when :trace then ['traces', File.join(id, 'trace.jsonl')]
                       else raise ArgumentError, 'Invalid session support kind'
                       end
        directory = sessions_dir(read_only: opts[:read_only] == true)
        legacy = File.join(directory, name)
        return legacy if File.exist?(legacy) || File.symlink?(legacy)

        path = File.join(directory, 'support', folder, name)
        return legacy unless File.exist?(path) || File.symlink?(path) || File.file?(File.join(directory, '.layout-v2'))
        return path if opts[:read_only]

        FileUtils.mkdir_p(File.dirname(path), mode: 0o700)
        raise IOError, 'Unsafe session support directory' unless File.realpath(File.dirname(path)) == File.expand_path(File.dirname(path))

        path
      end

      # Supported Method Parameters::
      #   sessions = PWN::AI::Sessions.list
      public_class_method def self.list(opts = {})
        dir = sessions_dir(read_only: true)
        references = opts[:references] || dependency_index
        Dir.glob(File.join(dir, '*.jsonl')).reverse.filter_map do |f|
          naming = retention_status(session_id: File.basename(f, '.jsonl'), references: references)
          next unless opts[:include_hidden] || naming[:visible] || File.basename(f, '.jsonl') == opts[:current_session_id].to_s

          {
            id: File.basename(f, '.jsonl'),
            title: metadata(session_id: File.basename(f, '.jsonl'))[:title],
            dependencies: references[:dependencies].fetch(File.basename(f, '.jsonl'), []),
            path: f,
            size: File.size(f),
            mtime: File.mtime(f).utc.iso8601,
            lines: File.readlines(f).count
          }.merge(naming)
        end
      end

      # Naming validity, dependency validity and physical safety are independent.
      # Supported Method Parameters::
      #   status = PWN::AI::Sessions.retention_status(session_id: id, references: index)
      public_class_method def self.retention_status(opts = {})
        id = opts[:session_id].to_s
        references = opts[:references] || dependency_index
        naming = title_status(session_id: id)
        errors = references.fetch(:session_errors, {}).fetch(id, [])
        dependencies = references[:dependencies].fetch(id, [])
        visible = errors.empty? && naming[:classification] != :unknown && (naming[:is_summarized] || !dependencies.empty?)
        naming.merge(visible: visible, dependencies: dependencies, dependency_errors: errors)
      end

      # Operator inventory separates global diagnostics from concise resumable rows.
      public_class_method def self.catalog(opts = {})
        references = dependency_index
        current_id = opts[:current_session_id].to_s
        inventory = list(references: references, include_hidden: true)
        rows = inventory.select { |row| row[:visible] || row[:id] == current_id }.sort_by { |row| [File.mtime(row[:path]).to_r, row[:id]] }
        limit = (opts[:limit] || 25).to_i.clamp(1, 200)
        offset = opts[:offset].nil? ? [rows.length - limit, 0].max : [opts[:offset].to_i, 0].max
        selected = rows.slice(offset, limit) || []
        has_more = offset + selected.length < rows.length
        active = rows.find { |row| row[:id] == current_id }
        selected = (selected + [active]).compact.uniq.sort_by { |row| [File.mtime(row[:path]).to_r, row[:id]] }
        storage = Dir.children(sessions_dir).group_by do |name|
          if File.directory?(File.join(sessions_dir, name))
            :support_directories
          elsif name.end_with?('.jsonl')
            :transcripts
          elsif name.end_with?('.meta.json')
            :metadata
          elsif name.end_with?('.lock')
            :locks
          elsif name.end_with?('.tmp')
            :temporary_files
          else
            :other
          end
        end.transform_values(&:length)
        { total: rows.length, physical_sessions: inventory.length, filtered_sessions: inventory.length - rows.length,
          returned: selected.length, storage: storage, has_previous: offset.positive?,
          offset: offset, limit: limit, has_more: has_more,
          sessions: selected.map { |row| row.slice(:id, :title, :mtime, :dependencies).merge(active: row[:id] == current_id) },
          unresolved_dependency_stores: references[:errors], diagnostics: references.fetch(:diagnostics, []) }
      end

      # Index retained loop evidence without reading vault/config/credential stores.
      # Supported Method Parameters::
      #   references = PWN::AI::Sessions.dependency_index
      # dependencies maps session IDs to files REFERENCING them (not files they
      # depend on). Unknown/malformed stores are errors, never inferred text links.
      public_class_method def self.dependency_index
        root = File.join(Dir.home, '.pwn')
        files = %w[learning.jsonl learning/disputed.jsonl mistakes.json memory.json memory.archive.json open_goal.json
                   policy.json policy_traj.jsonl preferences.jsonl reward_sentinel.json
                   skill_review.jsonl curriculum_kpi.jsonl extrospection.json findings.jsonl].map { |name| File.join(root, name) }
        directories = %w[runs missions jobs swarm curriculum engagements].map { |name| File.join(root, name) } + [SESSIONS_DIR]
        errors = directories.select { |dir| File.symlink?(dir) || (File.exist?(dir) && !File.directory?(dir)) }
        files.concat(Dir.glob(File.join(root, 'artifacts', '{manifest.jsonl,*/index.jsonl,*/engagement-memory.json}')))
        databases = Dir.glob(File.join(root, 'embeddings', '*.db'))
        errors.concat(%w[artifacts embeddings].map { |name| File.join(root, name) }.select { |dir| File.symlink?(dir) || (File.exist?(dir) && !File.directory?(dir)) })
        admission = Thread.current[:pwn_maintenance_admission]
        directories.each do |dir|
          next unless File.directory?(dir) && !File.symlink?(dir)

          pending = [[dir, Dir.each_child(dir)]]
          until pending.empty?
            begin
              path = File.join(pending.last[0], pending.last[1].next)
            rescue StopIteration
              pending.pop
              next
            end
            if admission && !admission.call
              errors << 'incomplete_dependency_index'
              break
            end
            if File.symlink?(path)
              errors << path
            elsif File.directory?(path)
              pending << [path, Dir.each_child(path)]
            elsif %w[.json .jsonl].include?(File.extname(path)) && File.basename(path) != 'loot.json'
              files << path
            end
          end
          break if errors.include?('incomplete_dependency_index')
        end
        dependencies = {}
        evidence_dependencies = {}
        provenance = {}
        session_errors = {}
        invalid_records = []
        diagnostics = []
        databases.each do |path|
          id = File.basename(path, '.db')
          next unless id.match?(SESSION_ID)

          raise IOError, 'Unsafe embedding store' unless File.file?(path) && File.realpath(path) == File.expand_path(path)

          dependencies[id] = [path]
        rescue IOError, SystemCallError
          errors << path
        end
        files.uniq.sort.each do |path|
          if admission && !admission.call
            errors << 'incomplete_dependency_index'
            break
          end
          next unless File.exist?(path) || File.symlink?(path)

          begin
            raise IOError, 'Unsafe dependency parent' if errors.any? { |parent| path.start_with?("#{parent}/") }
            raise IOError, 'Unsafe dependency store' unless File.file?(path) && File.realpath(path) == File.expand_path(path)

            if admission && !admission.call(bytes: File.size(path))
              errors << 'incomplete_dependency_index'
              break
            end
            bytes = File.binread(path)
            units = dependency_units(path: path, bytes: bytes)
            units.each do |locator, record|
              raise IOError, 'Invalid dependency record' unless record.is_a?(Hash)
              raise IOError, 'Invalid mistake entry' if path == File.join(root, 'mistakes.json') && !record.values.all?(Hash)

              if path == File.join(root, 'learning.jsonl') && record.key?('evidence_ref')
                PWN::AI::Agent::Learning::Learning.evidence_transcript(row: record)
                hash = record['evidence_ref']['sha256']
                evidence_dependencies[File.join(root, 'learning', 'evidence', "#{hash}.json")] = [path]
              end
              dependency_ids(path: path, root: root, records: [record]).uniq.each do |id|
                (dependencies[id] ||= []) << path
              end
              (provenance[record['session_id']] ||= []) << path if path.start_with?("#{SESSIONS_DIR}/requests/")
            rescue JSON::ParserError, IOError => e
              diagnostics << { path: path, locator: locator, code: e.message }
              owners = dependency_error_owners(path: path, root: root, record: record)
              if owners.empty?
                errors << path
              else
                owners.each { |id| (session_errors[id] ||= []) << path }
                invalid_records << { path: path, locator: locator, owners: owners, sha256: Digest::SHA256.hexdigest(bytes) }
              end
            end
          rescue JSON::ParserError, IOError, SystemCallError => e
            diagnostics << { path: path, code: e.is_a?(JSON::ParserError) ? 'Malformed JSON store' : e.message }
            errors << path
          end
        end
        result = { dependencies: dependencies.transform_values { |paths| paths.uniq.sort }, errors: errors.uniq.sort,
                   session_errors: session_errors.transform_values { |paths| paths.uniq.sort }, invalid_records: invalid_records }
        result[:diagnostics] = diagnostics unless diagnostics.empty?
        result[:evidence_dependencies] = evidence_dependencies unless evidence_dependencies.empty?
        result[:provenance] = provenance unless provenance.empty?
        result
      end

      # Keep row boundaries: an invalid shared row must not poison its neighbours.
      private_class_method def self.dependency_units(opts = {})
        path = opts[:path]
        bytes = opts[:bytes]
        if path.end_with?('.jsonl')
          return bytes.lines.each_with_index.map do |line, index|
            [index, JSON.parse(line)]
          rescue JSON::ParserError
            [index, nil]
          end
        end
        record = JSON.parse(bytes)
        return record.map { |key, value| [key, { key => value }] } if %w[mistakes.json memory.json memory.archive.json].include?(File.basename(path)) && record.is_a?(Hash)

        [[nil, record]]
      end

      # Extract only intact structural selectors, never prose or guessed IDs.
      private_class_method def self.dependency_error_owners(opts = {})
        record = opts[:record]
        return [] unless record.is_a?(Hash)

        relative = opts[:path].delete_prefix("#{opts[:root]}/")
        return record.keys.filter_map { |key| key[/\Areflect_(\d{8}_\d{6}_[0-9a-f]{8})_[0-9a-f]{8}\z/, 1] } if %w[memory.json memory.archive.json].include?(relative)

        schema = DEPENDENCY_SCHEMAS.find { |pattern, _| relative.match?(pattern) }
        return [] unless schema

        schema.last.flat_map do |selector|
          dependency_select(value: record, selector: selector, intact_only: true)
        rescue IOError
          []
        end.uniq.sort
      end

      private_class_method def self.dependency_ids(opts = {})
        path = opts[:path]
        records = opts[:records]
        if path.start_with?("#{SESSIONS_DIR}/")
          relative = path.delete_prefix("#{SESSIONS_DIR}/")
          # There is no cross-session link in the transcript/sidecar schema.
          return [] if relative.match?(%r{\A(?:support/metadata/)?[^/]+\.(?:jsonl|meta\.json)\z})
          return dependency_value(value: relative.split('/')[2]) if relative.match?(%r{\Asupport/traces/[^/]+/trace\.jsonl\z})
          return dependency_value(value: relative.split('/').first) if relative.match?(%r{\A[^/]+/trace\.jsonl\z})
          return request_checkpoint_dependencies(path: path, records: records) if relative.start_with?('requests/')

          raise IOError, 'Unknown session dependency store'
        end

        relative = path.delete_prefix("#{opts[:root]}/")
        return mistake_dependency_ids(records: records) if relative == 'mistakes.json'
        return memory_dependency_ids(records: records) if %w[memory.json memory.archive.json].include?(relative)
        return event_dependency_ids(name: relative, records: records) if %w[curriculum/log.jsonl extrospection.json].include?(relative)

        schema = DEPENDENCY_SCHEMAS.find { |pattern, _| relative.match?(pattern) }
        raise IOError, 'Unknown dependency store' unless schema

        ids = records.flat_map do |record|
          next [] if relative == 'policy_traj.jsonl' && complete_policy_trajectory?(record: record)
          next [] if relative == 'learning.jsonl' && record.key?('evidence_ref') && PWN::AI::Agent::Learning::Learning.evidence_complete?(row: record)

          # Swarm.bus_append passes a swarm ID through ArtifactRegistry's session
          # parameter. Its kind disambiguates that namespace, even on a collision.
          record = record.except('session') if relative == 'artifacts/manifest.jsonl' && record['kind'] == 'swarm-bus'
          schema.last.flat_map { |selector| dependency_select(value: record, selector: selector) }
        end
        # ArtifactRegistry and Engagement::Memory explicitly scope these paths by
        # session; arbitrary filenames, swarm IDs and run IDs are not session IDs.
        ids.concat(dependency_value(value: relative.split('/')[1])) if relative.match?(%r{\Aartifacts/[^/]+/(?:index\.jsonl|engagement-memory\.json)\z})
        ids
      end

      # Policy replay, training and metrics consume persisted transitions, never
      # Sessions.load. Keep IDs as provenance; incomplete legacy records still pin.
      private_class_method def self.complete_policy_trajectory?(opts = {})
        row = opts[:record]
        keys = %w[session_id request request_family kind engine started_at ended_at score verdict return attribution steps]
        return false unless (row.keys - keys).empty? && %w[session_id kind engine started_at ended_at].all? { |key| row[key].is_a?(String) }
        return false unless row['request_family'].is_a?(String) || row['request'].is_a?(String)
        return false unless row['session_id'].match?(SESSION_ID) && row['steps'].is_a?(Array)
        return false unless row['score'].nil? ? row['return'].nil? || row['return'].is_a?(Numeric) : row['score'].is_a?(Numeric) && row['return'].is_a?(Numeric)

        row['steps'].all? do |step|
          next false unless step.is_a?(Hash) && %w[state action next_state].all? { |key| step[key].is_a?(String) } && step['reward'].is_a?(Numeric)
          next true if step['action'] == 'final' && step['terminal'] == true && step['credit_mode'] == 'terminal_attribution' && step['credit_eligible'] == false

          step['duration'].is_a?(Numeric) && %w[ok terminal].all? { |key| [true, false].include?(step[key]) }
        end
      end

      # RequestRuntime.restore! consumes its own checkpoint, not Sessions.load.
      # Its identity is provenance, not a claim that the transcript is evidence.
      private_class_method def self.request_checkpoint_dependencies(opts = {})
        opts[:records].each do |row|
          raise IOError, 'Unsupported request checkpoint version' unless row['version'] == 1

          keys = %w[version generation session_id request_id original_request request amendments cwd started_at observations outcome events effects evidence
                    skill_destinations enabled_toolsets verification_contract]
          raise IOError, 'Unknown request checkpoint fields' unless (row.keys - keys).empty?

          sid = row['session_id']
          request = row['request_id']
          valid = sid.is_a?(String) && sid.match?(SESSION_ID) && request.is_a?(String) && !request.empty?
          raise IOError, 'Invalid request checkpoint identity' unless valid

          expected = File.join(SESSIONS_DIR, 'requests', Digest::SHA256.hexdigest(sid), "#{Digest::SHA256.hexdigest(request)}.json")
          raise IOError, 'Request checkpoint path identity mismatch' unless opts[:path] == expected

          valid = row['generation'].is_a?(Integer) && row['generation'].positive? &&
                  %w[original_request request cwd started_at].all? { |key| row[key].is_a?(String) } &&
                  %w[amendments events evidence].all? { |key| row[key].is_a?(Array) } &&
                  %w[observations effects].all? { |key| row[key].is_a?(Hash) } &&
                  %w[outcome verification_contract].all? { |key| row[key].nil? || row[key].is_a?(Hash) } &&
                  (row['enabled_toolsets'].nil? || row['enabled_toolsets'].is_a?(Array))
          # Older v1 writers omitted this map. Check path spelling without looking up destinations on disk.
          destinations = row.fetch('skill_destinations', {})
          valid &&= destinations.is_a?(Hash) && destinations.all? do |path, kind|
            next false if path.include?("\0") || path.include?('//')

            File.absolute_path(path, '/') == path && %w[file directory].include?(kind)
          end
          raise IOError, 'Invalid request checkpoint schema' unless valid
        end
        []
      end

      private_class_method def self.dependency_select(opts = {})
        value = opts[:value]
        selector = opts[:selector]
        return [] if value.nil?
        return dependency_value(value: value) if selector.empty?

        key, *rest = selector
        case key
        when :values, :items
          type = key == :values ? Hash : Array
          raise IOError, 'Invalid dependency container' unless value.is_a?(type)

          values = key == :values ? value.values : value
          values.flat_map do |item|
            dependency_select(value: item, selector: rest, intact_only: opts[:intact_only])
          rescue IOError
            raise unless opts[:intact_only]

            []
          end
        when :path
          raise IOError, 'Invalid dependency path' unless value.is_a?(String)
          return [] unless File.dirname(value) == SESSIONS_DIR && value.match?(/\.(?:meta\.json|jsonl)\z/)

          dependency_value(value: File.basename(value).sub(/\.(?:meta\.json|jsonl)\z/, ''))
        else
          raise IOError, 'Invalid dependency object' unless value.is_a?(Hash)

          dependency_select(value: value[key], selector: rest, intact_only: opts[:intact_only])
        end
      end

      private_class_method def self.dependency_value(opts = {})
        value = opts[:value]
        return [] if value.nil?
        raise IOError, 'Invalid session reference' unless value.is_a?(String)

        value.match?(SESSION_ID) ? [value] : []
      end

      # Mistakes.for_tool/top/prompt_hint/resolve consume the stored error, fix and
      # counters. sessions/verified_sessions are occurrence/verification provenance;
      # previous_user/previous_assistant read only the caller's CURRENT correction.
      # Incomplete or unfamiliar historical rows remain protected, never repaired.
      private_class_method def self.mistake_dependency_ids(opts = {})
        keys = %w[signature tool error snippet count drift_count first_seen last_seen sessions resolved fix source
                  cause sample_args shape needs_code_change meta regressed structured_fix resolved_at parked
                  needs_human park_reason parked_at hint_outcomes verified_sessions last_verified hint_misses hint_confidence]
        opts[:records].flat_map do |record|
          record.flat_map do |signature, row|
            raise IOError, 'Invalid mistake entry' unless row.is_a?(Hash)

            ids = %w[sessions verified_sessions].flat_map { |field| dependency_select(value: row, selector: [field, :items]) }
            complete = (row.keys - keys).empty? && row['signature'] == signature &&
                       %w[tool error snippet first_seen last_seen source].all? { |key| row[key].is_a?(String) } &&
                       row['count'].is_a?(Integer) && row['count'] >= 0 && [true, false].include?(row['resolved']) &&
                       row['sessions'].is_a?(Array) && (row['fix'].nil? || row['fix'].is_a?(String))
            complete ? [] : ids
          end
        end
      end

      private_class_method def self.memory_dependency_ids(opts = {})
        opts[:records].flat_map do |record|
          raise IOError, 'Invalid memory entries' unless record.values.all?(Hash)

          # Learning.reflect persists the lesson itself. Memory.recall/search read
          # value, never resolve this provenance key back to a transcript.
          keys = %w[value category timestamp source confidence importance ttl hits last_hit namespace]
          record.flat_map do |key, row|
            id = key[/\Areflect_(\d{8}_\d{6}_[0-9a-f]{8})_[0-9a-f]{8}\z/, 1]
            complete = (row.keys - keys).empty? && %w[value category timestamp source].all? { |field| row[field].is_a?(String) }
            id && !complete ? [id] : []
          end
        end
      end

      private_class_method def self.event_dependency_ids(opts = {})
        opts[:records].flat_map do |record|
          if opts[:name] == 'curriculum/log.jsonl'
            # Curriculum.practice persists run results only for this event.
            next [] unless record['event'] == 'practice'

            practice_dependency_ids(record: record)
          else
            observations = record.fetch('observations', [])
            raise IOError, 'Invalid extrospection observations' unless observations.is_a?(Array) && observations.all?(Hash)

            observations.flat_map do |observation|
              # auto_extrospect writes ['drift', session_id]; other tags are free text.
              next [] unless observation['source'] == 'auto_extrospect'

              tags = observation.fetch('tags', [])
              raise IOError, 'Invalid extrospection tags' unless tags.is_a?(Array)
              next [] unless tags.first == 'drift'

              ids = dependency_value(value: tags[1])
              # Extrospection.observations/drift consume saved data/snapshots;
              # the tag is attribution only. Keep incomplete observations pinned.
              keys = %w[id source category target data tags ttl timestamp]
              complete = (observation.keys - keys).empty? && %w[id source category timestamp].all? { |key| observation[key].is_a?(String) } &&
                         observation['data'].is_a?(String) && tags.all?(String)
              complete ? [] : ids
            end
          end
        end
      end

      # Curriculum.log has no replay reader: practice consumes self_play's result
      # immediately, including unknown/failed verdicts. offline_judge discovers
      # actual transcripts plus verified Learning evidence, never log run IDs.
      private_class_method def self.practice_dependency_ids(opts = {})
        record = opts[:record]
        ids = dependency_select(value: record, selector: ['data', :items, 'runs', :items, 'session_id'])
        return ids unless record['ts'].is_a?(String) && (record.keys - %w[ts event data]).empty? && record['data'].is_a?(Array)

        record['data'].flat_map do |result|
          next dependency_select(value: result, selector: ['runs', :items, 'session_id']) unless result['runs'].is_a?(Array)

          result['runs'].flat_map do |run|
            refs = dependency_select(value: run, selector: ['session_id'])
            complete = run['prompt'].is_a?(String) && run.key?('final') && run.key?('trace') &&
                       (run['final'].nil? || run['final'].is_a?(String)) && (run['trace'].nil? || run['trace'].is_a?(String)) &&
                       run.key?('score') && (run['score'].nil? || run['score'].is_a?(Numeric)) && run.key?('verdict')
            complete ? [] : refs
          end
        end
      end

      # Hold a kernel-owned shared lease until the caller closes this handle.
      # Cleanup takes an exclusive lock on this same permanent inode. No PID or
      # timestamp can grant ownership; exit/crash closes the actual descriptor.
      # Supported Method Parameters::
      #   lease = PWN::AI::Sessions.activate(session_id: 'required - stable transcript identifier for activity ownership', creating: 'optional - allow creation under the lease')
      public_class_method def self.activate(opts = {})
        sid = opts[:session_id].to_s
        raise ArgumentError, 'Invalid session ID' if sid.empty? || File.basename(sid) != sid || sid.include?("\0") || sid == '.' || sid == '..'

        register_activity_owner
        lock = File.open(support_path(kind: :lease, session_id: sid), File::RDWR | File::CREAT | File::NOFOLLOW, 0o600) # rubocop:disable Style/FileOpen -- caller owns the lease lifetime
        lock.close_on_exec = true
        raise IOError, "Session #{sid} is being removed" unless lock.flock(File::LOCK_SH | File::LOCK_NB)
        raise IOError, "Session #{sid} not found" unless opts[:creating] || File.file?(File.join(sessions_dir, "#{sid}.jsonl"))

        lock
      rescue Exception # rubocop:disable Lint/RescueException -- interrupts must close untransferred lease descriptors
        lock&.close
        raise
      end

      # Closing, not LOCK_UN, preserves independent and inherited owners.
      # Supported Method Parameters::
      #   PWN::AI::Sessions.deactivate(lease: 'required - handle returned by activate')
      public_class_method def self.deactivate(opts = {})
        lease = opts[:lease]
        lease.close if lease && !lease.closed?
        nil
      end

      # A held capability marker distinguishes upgraded idle launchers from legacy
      # processes with unknowable in-memory ownership. This is NOT a session pin.
      private_class_method def self.register_activity_owner
        return unless File.file?('/proc/self/stat')

        start = File.read('/proc/self/stat').split(') ').last.split[19]
        path = support_path(kind: :owner, session_id: "#{Process.pid}-#{start}")
        @activity_owner_mutex ||= Mutex.new
        @activity_owner_mutex.synchronize do
          # A fork can inherit a Hash still being iterated by a vanished thread.
          # Insert into a fresh registry, never into that inherited iterator.
          @activity_owners = (@activity_owners || {}).reject do |owner_path, handle|
            expired = !File.exist?(owner_path) || !owner_path.include?(".activity-owner-#{Process.pid}-")
            handle.close if expired && !handle.closed?
            expired
          end
          return if @activity_owners[path] && !@activity_owners[path].closed?

          marker = File.open(path, File::RDWR | File::CREAT | File::NOFOLLOW, 0o600) # rubocop:disable Style/FileOpen -- process-lifetime capability marker
          marker.close_on_exec = true
          raise IOError, 'Activity owner marker already locked' unless marker.flock(File::LOCK_EX | File::LOCK_NB)

          @activity_owners[path] = marker
        end
        nil
      end

      # Probe kernel ownership without trusting stale marker contents.
      # Supported Method Parameters::
      #   active = PWN::AI::Sessions.active?(session_id: 'required - stable transcript identifier for activity ownership')
      public_class_method def self.active?(opts = {})
        sid = opts[:session_id].to_s
        raise ArgumentError, 'Invalid session ID' if sid.empty? || File.basename(sid) != sid || sid == '.' || sid == '..'

        path = support_path(kind: :lease, session_id: sid, read_only: true)
        File.open(path, File::RDONLY | File::NOFOLLOW) do |lock|
          !lock.flock(File::LOCK_EX | File::LOCK_NB)
        end
      rescue Errno::ENOENT
        false
      end

      # Supported Method Parameters::
      #   session = PWN::AI::Sessions.create(
      #     title: 'optional - human title, capped at seven whitespace-separated words',
      #     source: 'optional - e.g. pwn-ai',
      #     id: 'optional - fixed session id (tests / replay); default timestamp_hex',
      #     active: 'optional - return an owned lease with the new session'
      #   )
      public_class_method def self.create(opts = {})
        dir = sessions_dir
        id = opts[:id].to_s.strip
        if id.empty?
          ts = Time.now.utc.strftime('%Y%m%d_%H%M%S')
          rand = SecureRandom.hex(4)
          id = "#{ts}_#{rand}"
        end
        path = File.join(dir, "#{id}.jsonl")
        lease = activate(session_id: id, creating: true)
        raise "Session #{id} already exists" if File.exist?(path)

        meta = {
          id: id,
          title: bounded_title(title: opts[:title] || "pwn-ai session #{id}"),
          source: opts[:source] || 'pwn-ai',
          created_at: Time.now.utc.iso8601
        }

        meta = PWN::Redaction.redact(value: meta)
        File.open(path, File::WRONLY | File::CREAT | File::EXCL, 0o600) do |f|
          f.puts(JSON.dump(role: 'system', content: "Session started: #{meta[:title]}", timestamp: meta[:created_at]))
        end
        write_metadata(session_id: id, metadata: meta)
        result = { id: id, path: path, meta: meta }
        result[:lease] = lease if opts[:active]
        result
      ensure
        deactivate(lease: lease) unless result && opts[:active]
      end

      # Read durable session naming metadata, including legacy transcript titles.
      # Normalize old titles without rewriting files; list, resume and panes share
      # this effective title. Explicit titles follow the same seven-word limit.
      public_class_method def self.metadata(opts = {})
        sid = opts[:session_id].to_s
        path = support_path(kind: :metadata, session_id: sid, read_only: true)
        if File.file?(path)
          stored = JSON.parse(File.read(path), symbolize_names: true)
          return stored.merge(id: sid, title: bounded_title(title: stored[:title])) if stored.is_a?(Hash) && !bounded_title(title: stored[:title]).empty?
        end

        first = File.open(File.join(SESSIONS_DIR, "#{sid}.jsonl"), &:gets)
        row = JSON.parse(first.to_s, symbolize_names: true)
        title = row[:content].to_s.delete_prefix('Session started: ') if row[:role] == 'system' && row[:content].to_s.start_with?('Session started: ')
        { id: sid, title: bounded_title(title: title.to_s.empty? ? "pwn-ai session #{sid}" : title) }
      rescue Errno::ENOENT, JSON::ParserError, ArgumentError
        { id: sid, title: bounded_title(title: "pwn-ai session #{sid}") }
      end

      # Read strict persisted title provenance, never infer LLM work from title text.
      # Supported Method Parameters::
      #   status = PWN::AI::Sessions.title_status(session_id: 'required - canonical session ID')
      public_class_method def self.title_status(opts = {})
        sid = opts[:session_id].to_s
        status = { title_source: nil, is_summarized: false, classification: :unknown, title_reason: 'invalid_session' }
        return status unless sid.match?(SESSION_ID)

        path = File.join(SESSIONS_DIR, "#{sid}.jsonl")
        return status.merge(title_reason: 'invalid_transcript') unless cleanup_transcript_valid?(path: path)

        meta_path = support_path(kind: :metadata, session_id: sid, read_only: true)
        return status.merge(classification: :unnamed, title_reason: 'missing_summary_provenance') unless File.exist?(meta_path) || File.symlink?(meta_path)
        return status.merge(title_reason: 'unsafe_metadata') unless File.file?(meta_path) && !File.symlink?(meta_path)

        meta = JSON.parse(File.read(meta_path))
        return status.merge(title_reason: 'invalid_metadata') unless meta.is_a?(Hash)

        status[:title_source] = meta['title_source']
        keys = %w[id title source created_at updated_at title_source title_aliases title_history summary summary_turns]
        valid = (meta.keys - keys).empty? && meta['title'].is_a?(String) && !bounded_title(title: meta['title']).empty?
        valid &&= !meta.key?('id') || meta['id'] == sid
        valid &&= !meta.key?('source') || %w[pwn-ai pwn-ai-cli pwn-ai-swarm].include?(meta['source'])
        valid &&= !meta.key?('summary') || meta['summary'].is_a?(String)
        valid &&= !meta.key?('summary_turns') || (meta['summary_turns'].is_a?(Integer) && meta['summary_turns'] >= 0)
        valid &&= %w[title_aliases title_history].all? { |key| !meta.key?(key) || (meta[key].is_a?(Array) && meta[key].all?(String)) }
        return status.merge(title_reason: 'invalid_metadata') unless valid

        case meta['title_source']
        when 'summary'
          return status.merge(title_reason: 'incomplete_summary_provenance') unless meta['summary'].is_a?(String) && !meta['summary'].match?(/\A[[:space:]]*\z/) && meta['summary_turns'].is_a?(Integer) && meta['summary_turns'].positive?
          return status.merge(classification: :unnamed, title_reason: 'placeholder_not_summary') unless summary_title_valid?(title: meta['title'])

          status.merge(is_summarized: true, classification: :named, title_reason: 'llm_summary')
        when 'provisional', 'manual', nil, ''
          reason = %w[provisional manual].include?(meta['title_source']) ? "#{meta['title_source']}_not_summary" : 'missing_summary_provenance'
          status.merge(classification: :unnamed, title_reason: reason)
        else
          status.merge(title_reason: 'unknown_title_source')
        end
      rescue JSON::ParserError, IOError, SystemCallError, ArgumentError
        status.merge(title_reason: 'unreadable_metadata')
      end

      # Reject default identifiers even if a provider echoes one as its title.
      private_class_method def self.summary_title_valid?(opts = {})
        title = bounded_title(title: opts[:title]).strip
        !title.empty? && !title.match?(/\Apwn-ai(?: session \d{8}_\d{6}_[a-f0-9]{8}| \d{4}-\d{2}-\d{2} \d{2}:\d{2})?\z/)
      end

      # Structural deletion guard shared by listing and scheduled cleanup.
      private_class_method def self.cleanup_transcript_valid?(opts = {})
        path = opts[:path]
        return false unless File.file?(path) && !File.symlink?(path)

        rows = File.foreach(path).map { |line| JSON.parse(line) }
        return false if rows.empty? || rows.any? { |row| !row.is_a?(Hash) || !%w[system user assistant tool observation].include?(row['role']) || !row.key?('content') }

        first = rows.first
        return false unless first['role'] == 'system' && first['content'].is_a?(String) && first['content'].start_with?('Session started: ')

        rows.all? do |row|
          (row.keys - %w[role content timestamp title step_reward]).empty? &&
            (!row.key?('title') || row['title'].is_a?(String)) &&
            (!row.key?('step_reward') || (row['role'] == 'tool' && row['step_reward'].is_a?(Integer) && [-1, 0, 1].include?(row['step_reward'])))
        end
      rescue JSON::ParserError, IOError, SystemCallError
        false
      end

      # Resolve an exact id first, then a unique current or previously displayed title.
      # A background summary must not invalidate a name just copied from the menu.
      public_class_method def self.resolve(opts = {})
        identifier = opts[:identifier].to_s
        rows = list(include_hidden: true)
        return identifier if rows.any? { |row| row[:id] == identifier }

        titles = rows.to_h do |row|
          aliases = Array(metadata(session_id: row[:id])[:title_aliases]).map { |title| bounded_title(title: title) }.reject(&:empty?)
          [row[:id], [row[:title]] + aliases]
        end
        matches = rows.select { |row| titles[row[:id]].include?(identifier) }
        if matches.empty? && identifier.match?(/\A(["']).*\1\z/m)
          unquoted = Shellwords.shellsplit(identifier)
          if unquoted.length == 1
            return unquoted.first if rows.any? { |row| row[:id] == unquoted.first }

            matches = rows.select { |row| titles[row[:id]].include?(unquoted.first) }
          end
        end
        raise AmbiguousTitle.new(identifier: identifier, candidates: matches) if matches.length > 1
        raise ArgumentError, "Session #{identifier.inspect} not found" if matches.empty?

        matches.first[:id]
      end

      # Seed a local provisional title before any provider work begins.
      public_class_method def self.provisional_title(opts = {})
        sid = opts[:session_id].to_s
        text = bounded_title(title: PWN::Redaction.redact(value: opts[:request].to_s).gsub(/[[:space:][:cntrl:]]+/, ' '))
        METADATA_MUTEX.synchronize do
          meta = metadata(session_id: sid)
          if !text.empty? && meta[:title] == "pwn-ai session #{sid}"
            meta = meta.merge(title: text, title_source: 'provisional')
            write_metadata(session_id: sid, metadata: meta)
          end
          meta
        end
      end

      # Summarize newly persisted turns into a rolling overall conversation summary.
      # Call from a worker, never the terminal/input thread. Failed summaries retain
      # the provisional/previous title and leave the cursor available for retry.
      public_class_method def self.refresh_title(opts = {})
        previous_config = Thread.current[:pwn_session_title_config]
        previous_runtime = Thread.current[:pwn_request_runtime]
        Thread.current[:pwn_session_title_config] = Marshal.load(Marshal.dump(opts[:ai_config] || PWN::Config::Env[:ai]))
        Thread.current[:pwn_request_runtime] = nil
        sid = opts[:session_id].to_s
        lease = activate(session_id: sid)
        original = metadata(session_id: sid)
        rows = load(session_id: sid).select { |row| %w[user assistant].include?(row[:role].to_s) }
        cursor = original[:summary_turns].to_i
        return original if rows.length <= cursor

        result = original
        text = rows.drop(cursor).map { |row| "#{row[:role]}: #{row[:content]}" }.join("\n")
        # Character chunks keep Unicode intact, including four-byte characters.
        text.chars.each_slice(1500) do |chunk|
          output = PWN::AI::Router.summarize(text: "Previous overall summary: #{result[:summary]}\nNew conversation turns:\n#{chunk.join}", llm: true, session: true)
          raise IOError, 'Session title provider returned no text' if output.to_s.strip.empty?

          parsed = JSON.parse(output.to_s.strip.sub(/\A```(?:json)?\s*/, '').sub(/\s*```\z/, ''), symbolize_names: true)
          raise ArgumentError, 'Invalid summary response' unless parsed.is_a?(Hash) && parsed[:title].is_a?(String) && parsed[:summary].is_a?(String)
          raise ArgumentError, 'Invalid summary title' if !summary_title_valid?(title: parsed[:title]) || parsed[:summary].strip.empty?

          result = result.merge(title: bounded_title(title: parsed[:title].gsub(/[[:space:][:cntrl:]]+/, ' ')), summary: parsed[:summary])
        end
        METADATA_MUTEX.synchronize do
          current = metadata(session_id: sid)
          return current unless current[:summary_turns].to_i == cursor

          result = result.merge(title_aliases: (Array(current[:title_aliases]) + [current[:title]]).uniq) unless result[:title] == current[:title]
          result = PWN::Redaction.redact(value: result.merge(summary_turns: rows.length, title_source: 'summary', updated_at: Time.now.utc.iso8601))
          write_metadata(session_id: sid, metadata: result)
          result
        end
      rescue StandardError => e
        opts[:on_error]&.call(e.class.name)
        original
      ensure
        Thread.current[:pwn_session_title_config] = previous_config
        Thread.current[:pwn_request_runtime] = previous_runtime
        deactivate(lease: lease)
      end

      # Bound titles only, retaining internal whitespace and quotes for exact resume.
      private_class_method def self.bounded_title(opts = {})
        text = opts[:title].to_s.gsub(/[[:cntrl:]]/, ' ').sub(/\A[[:space:]]+/, '')
        text[/\A[^[:space:]]+(?:[[:space:]]+[^[:space:]]+){0,#{TITLE_WORD_MAX - 1}}/].to_s
      end

      private_class_method def self.write_metadata(opts = {})
        sid = opts[:session_id].to_s
        lease = activate(session_id: sid)
        path = support_path(kind: :metadata, session_id: sid)
        return unless File.file?(File.join(sessions_dir, "#{sid}.jsonl"))

        tmp = "#{path}.#{SecureRandom.hex(8)}.tmp"
        File.open(tmp, File::WRONLY | File::CREAT | File::EXCL, 0o600) do |file|
          file.write(JSON.generate(PWN::Redaction.redact(value: opts[:metadata])))
          file.flush
          file.fsync
        end
        File.rename(tmp, path)
      ensure
        FileUtils.rm_f(tmp) if tmp
        deactivate(lease: lease)
      end

      # Supported Method Parameters::
      #   PWN::AI::Sessions.append(
      #     session_id: 'required',
      #     role: 'user|assistant|system|observation',
      #     content: 'the message or obs'
      #   )
      public_class_method def self.append(opts = {})
        sid = opts[:session_id]
        raise 'ERROR: session_id required' unless sid

        lease = activate(session_id: sid)
        path = File.join(sessions_dir, "#{sid}.jsonl")
        raise "Session #{sid} not found" unless File.exist?(path)

        role = (opts[:role] || 'user').to_s
        raw = opts[:content]
        PWN::Redaction.capture(value: raw, vault: true) if raw.is_a?(String) && %w[tool observation].include?(role)
        content = PWN::Redaction.redact(value: raw)
        if content.is_a?(String)
          # Write-path policy: cap bulk by role using compact limits so append
          # cannot grow transcripts past TOOL_CONTENT_MAX / ASSISTANT_CONTENT_MAX.
          cap = case role
                when 'tool' then TOOL_CONTENT_MAX
                when 'assistant' then ASSISTANT_CONTENT_MAX
                else ASSISTANT_CONTENT_MAX * 2
                end
          content = "#{content[0, cap]}…[compacted]" if content.bytesize > cap
          content = redact(content: content)
        end
        content = PWN::AI::Agent::Result.utf8_value(value: content) if content.is_a?(String) || content.is_a?(Hash) || content.is_a?(Array)
        entry = {
          role: redact(content: role),
          content: content,
          timestamp: Time.now.utc.iso8601
        }
        File.open("#{path}.write.lock", File::RDWR | File::CREAT | File::NOFOLLOW, 0o600) do |writer|
          writer.flock(File::LOCK_EX)
          File.open(path, File::WRONLY | File::APPEND | File::NOFOLLOW) do |file|
            file.puts(JSON.dump(entry))
            file.flush
            file.fsync
          end
        end
        provisional_title(session_id: sid, request: content) if role == 'user'
        entry
      ensure
        deactivate(lease: lease)
      end

      # Supported Method Parameters::
      #   transcript = PWN::AI::Sessions.load(session_id: 'required')
      public_class_method def self.load(opts = {})
        sid = opts[:session_id].to_s
        raise ArgumentError, 'Invalid session ID' if sid.empty? || File.basename(sid) != sid || sid.include?("\0") || %w[. ..].include?(sid)

        path = File.join(sessions_dir, "#{sid}.jsonl")
        raise IOError, 'Unsafe session transcript' if File.symlink?(path) || (File.exist?(path) && File.realpath(path) != File.expand_path(path))
        return PWN::AI::Agent::Learning::Learning.session_evidence(session_id: sid) || [] unless File.exist?(path)

        File.open(path, File::RDONLY | File::NOFOLLOW) { |file| file.each_line.map { |line| JSON.parse(line, symbolize_names: true) } }
      end

      # Newest session that is not exclude_session_id (the prior pwn-ai run).
      #
      # Supported Method Parameters::
      #   id = PWN::AI::Sessions.previous_id(
      #     exclude_session_id: 'optional - current session to skip'
      #   )
      public_class_method def self.previous_id(opts = {})
        exclude = opts[:exclude_session_id].to_s
        rows = list(include_hidden: true).sort_by { |s| [s[:mtime].to_s, s[:id].to_s] }.reverse
        hit = rows.find { |s| s[:id].to_s != exclude }
        hit && hit[:id].to_s
      rescue StandardError
        nil
      end

      # Search prior session transcripts for query terms. Current session is
      # excluded by default — that tail is already in RECENT TURNS.
      #
      # Supported Method Parameters::
      #   hits = PWN::AI::Sessions.recall(
      #     query: 'optional - substring / tokens to match',
      #     exclude_session_id: 'optional - skip this id (current session)',
      #     include_current: 'optional - Boolean include excluded id (default false)',
      #     limit: 'optional - max hits (default 12)',
      #     max_files: 'optional - newest files to scan (default 40)',
      #     truncate: 'optional - chars per hit (default 280)'
      #   )
      public_class_method def self.recall(opts = {})
        query = opts[:query].to_s.downcase
        tokens = query.split(/\W+/).reject { |t| t.length < 3 }
        limit = (opts[:limit] || 12).to_i
        limit = 12 if limit <= 0
        max_files = (opts[:max_files] || 40).to_i
        max_files = 40 if max_files <= 0
        trunc = (opts[:truncate] || 280).to_i
        trunc = 280 if trunc <= 0
        exclude = opts[:exclude_session_id].to_s
        include_current = opts[:include_current] == true

        hits = []
        target = opts[:target].to_s.downcase
        list(include_hidden: true).sort_by { |s| s[:mtime].to_s }.reverse.first(max_files).each do |sess|
          sid = sess[:id].to_s
          next if !include_current && !exclude.empty? && sid == exclude

          load(session_id: sid).each do |row|
            next unless row.is_a?(Hash)
            # A notice row is the host's handoff for a run that ended without
            # a final: what was done and how to resume, recallable by the
            # next request like any turn.
            next unless %w[user assistant notice].include?(row[:role].to_s)

            body = row[:content].to_s
            if body.include?('[compacted') && body =~ /ref=(\S+)/
              ref = Regexp.last_match(1)
              body = File.read(ref) if File.file?(ref)
            end
            next if body.strip.empty?
            next if !target.empty? && !body.downcase.include?(target)

            score = recall_score(body: body.downcase, query: query, tokens: tokens)
            next if score <= 0 && target.empty?

            score = [score, 1].max unless target.empty?

            hits << {
              session_id: sid,
              role: row[:role].to_s,
              timestamp: row[:timestamp],
              content: body.length > trunc ? "#{body[0, trunc]}…[truncated]" : body,
              score: score
            }
          end
        end
        hits.sort_by { |h| [-h[:score].to_f, h[:timestamp].to_s] }.first(limit)
      rescue StandardError
        []
      end

      private_class_method def self.recall_score(opts = {})
        body = opts[:body].to_s
        query = opts[:query].to_s
        tokens = Array(opts[:tokens])
        return 1 if query.empty?

        score = 0
        score += 5 if !query.empty? && body.include?(query)
        expand_tokens(tokens: tokens).each { |tok| score += 1 if body.include?(tok) }
        score
      end

      private_class_method def self.expand_tokens(opts = {})
        tokens = Array(opts[:tokens]).map(&:to_s)
        table = {
          'bypass' => %w[evasion evade],
          'evasion' => %w[bypass evade],
          'throttle' => %w[rate limit ratelimit],
          'rate' => %w[throttle],
          'limit' => %w[throttle],
          'login' => %w[auth authentication]
        }
        tokens.flat_map { |tok| [tok] + Array(table[tok]) }.uniq
      end

      # Supported Method Parameters::
      #   history_for_ai = PWN::AI::Sessions.to_response_history(session_id:)
      #   (converts transcript to the response_history format used by PWN::AI::Providers::* .chat)
      public_class_method def self.to_response_history(opts = {})
        transcript = load(session_id: opts[:session_id])
        choices = transcript.map do |e|
          {
            role: e[:role],
            content: e[:content]
          }
        end

        {
          id: opts[:session_id],
          object: 'session.transcript',
          model: 'pwn-ai',
          usage: {},
          choices: choices
        }
      end

      # Current-session conversation for the next LLM call. User + assistant
      # only (no tool/observation). Always on — not gated by recall wording.
      # Tail-window by max_chars so a long JSONL cannot blow the context.
      #
      #   msgs = PWN::AI::Sessions.to_llm_messages(
      #     session_id: 'required',
      #     max_chars: 'optional - keep newest turns under this (default 48_000)',
      #     skip_request: 'optional - drop a trailing user line equal to this'
      #   )
      public_class_method def self.to_llm_messages(opts = {})
        sid = opts[:session_id]
        return [] if sid.to_s.empty?

        max_chars = opts[:max_chars].to_i
        max_chars = 48_000 if max_chars <= 0
        skip = opts[:skip_request].to_s
        rows = load(session_id: sid).select do |row|
          next false unless row.is_a?(Hash)

          role = row[:role].to_s
          next false unless %w[user assistant].include?(role)

          body = row[:content].to_s
          next false if body.strip.empty?

          true
        end
        if !skip.empty? && rows.last && rows.last[:role].to_s == 'user' && rows.last[:content].to_s == skip
          rows = rows[0...-1]
        elsif !skip.empty?
          rows = rows.reject { |row| row[:role].to_s == 'user' && row[:content].to_s == skip }
        end

        picked = []
        used = 0
        rows.reverse_each do |row|
          body = row[:content].to_s
          n = body.length
          break if picked.any? && (used + n) > max_chars

          picked.unshift(role: row[:role].to_s, content: body)
          used += n
        end
        picked
      rescue StandardError
        []
      end

      # Store locks precede transcript leases and transcript writer locks. All
      # maintenance acquisitions are nonblocking, including initially absent stores.
      # Learning precedes Backups (the coordinator already owns both). Producers
      # take their store lock then a nonblocking shared source lease before reading
      # or publishing references; a publisher losing deletion must reject the source.
      public_class_method def self.with_dependency_locks(opts = {})
        return yield if opts[:dry_run] || dependency_locks_owned?

        locks = []
        previous = Thread.current[:pwn_session_dependency_locks]
        learning = PWN::AI::Agent::Learning::Learning.send(:learning_lock, nonblocking: true)
        raise IOError, 'Dependency writer active: Learning' if learning == :busy

        return PWN::Config::Backup.transaction { with_dependency_locks(opts.merge(backup: false)) { yield } } if opts[:backup] && !PWN::Config::Backup.active? # rubocop:disable Style/ExplicitBlockArgument -- public module contract accepts only the options hash

        root = File.join(Dir.home, '.pwn')
        paths = [File.join(File.dirname(PWN::Triage::Findings::FILE), '.findings-write.lock'),
                 File.join(root, '.swarm-continuations.lock'), "#{PWN::AI::Memory::MEMORY_FILE}.write.lock",
                 "#{PWN::AI::Agent::Learning::Mistakes::MISTAKES_FILE}.write.lock"]
        # The index scans HOME; explicit writer paths may be overridden by callers.
        paths.concat(%w[.findings-write.lock memory.json.write.lock mistakes.json.write.lock].map { |name| File.join(root, name) })
        paths << File.join(root, '.learning-write.lock') unless File.dirname(PWN::AI::Agent::Learning::Learning::LEARNING_FILE) == root
        paths = paths.uniq.sort
        paths.each do |path|
          FileUtils.mkdir_p(File.dirname(path), mode: 0o700)
          raise IOError, 'Unsafe dependency lock directory' unless File.realpath(File.dirname(path)) == File.expand_path(File.dirname(path))

          lock = File.open(path, File::RDWR | File::CREAT | File::NOFOLLOW, 0o600) # rubocop:disable Style/FileOpen -- transaction owns all handles
          locks << lock
          raise IOError, 'Dependency writer active' unless lock.flock(File::LOCK_EX | File::LOCK_NB)
        end
        Thread.current[:pwn_session_dependency_locks] = { pid: Process.pid, thread: Thread.current, root: root, locks: locks }
        yield
      ensure
        if locks
          Thread.current[:pwn_session_dependency_locks] = previous
          locks.reverse_each(&:close)
          PWN::AI::Agent::Learning::Learning.send(:learning_unlock, lock: learning) if learning && learning != :busy
        end
      end

      private_class_method def self.dependency_locks_owned?
        owner = Thread.current[:pwn_session_dependency_locks]
        owner && owner[:pid] == Process.pid && owner[:thread] == Thread.current &&
          owner[:root] == File.join(Dir.home, '.pwn') && owner[:locks].none?(&:closed?)
      end

      # Supported Method Parameters::
      #   PWN::AI::Sessions.delete(
      #     session_id: 'required',
      #     force: 'optional - Boolean bypass pin policy (default false)'
      #   )
      # Refuses deletion of pinned sessions (hot/gold/mistake/current) unless force:true.
      public_class_method def self.delete(opts = {})
        return with_dependency_locks(backup: true) { delete(opts) } unless dependency_locks_owned?

        sid = opts[:session_id].to_s
        raise 'ERROR: session_id required' if sid.to_s.empty?
        raise ArgumentError, 'Invalid session ID' if File.basename(sid) != sid || sid.include?("\0") || sid == '.' || sid == '..'

        force = opts[:force] ? true : false
        path = File.join(sessions_dir, "#{sid}.jsonl")
        lock_path = support_path(kind: :lease, session_id: sid)
        lock = opts[:cleanup_lock] || File.open(lock_path, File::RDWR | File::CREAT | File::NOFOLLOW, 0o600)
        raise IOError, "Session #{sid} is active" unless File.identical?(lock, lock_path) && lock.flock(File::LOCK_EX | File::LOCK_NB)

        unless force
          pins = protected_session_ids(current_session_id: opts[:current_session_id], hot_days: opts[:hot_days], include_activity: false)
          raise "ERROR: refusing to delete protected session #{sid.inspect} (pinned by HOT_DAYS/gold/mistakes/current; pass force:true)" if pins.include?(sid.to_s)
        end

        paths = [path, support_path(kind: :metadata, session_id: sid, read_only: true)].select { |file| File.exist?(file) || File.symlink?(file) }
        return true if paths.empty?

        progress = { session_id: sid, state: 'prepared', deleted_paths: [], remaining_paths: paths.dup }
        journal = opts[:deletion_progress] || deletion_journal(session_id: sid, paths: paths)
        journal.call(progress)
        paths.each do |file|
          File.unlink(file)
          progress[:deleted_paths] << file
          progress[:remaining_paths].delete(file)
          journal.call(progress)
        end
        progress[:state] = 'committed'
        journal.call(progress)
        true
      rescue StandardError, Interrupt, SystemExit => e
        if progress && journal
          progress[:state] = 'interrupted'
          progress[:error] = e.class.name
          begin
            journal.call(progress)
          rescue StandardError => journal_error
            progress[:journal_error] = journal_error.class.name
          end
          raise PartialDeletion, progress if e.is_a?(StandardError) && progress[:deleted_paths].any?
        end
        raise
      ensure
        lock&.close unless opts[:cleanup_lock]
      end

      # The callback form lets the coordinator use its already verified backup
      # without duplicating payload I/O or overwriting its multi-session ledger.
      private_class_method def self.deletion_journal(opts = {})
        id = opts[:session_id]
        directory = PWN::Config::Backup.directory(label: 'session-delete')
        record = { id: id, files: {} }
        opts[:paths].each do |path|
          raise IOError, 'Unsafe deletion source' unless File.file?(path) && File.realpath(path) == File.expand_path(path)

          bytes = File.binread(path)
          digest = Digest::SHA256.hexdigest(bytes)
          target = File.join(directory, File.basename(path))
          atomic_publish(path: target, bytes: bytes)
          raise IOError, 'Deletion backup mismatch' unless Digest::SHA256.file(target).hexdigest == digest && File.binread(path) == bytes

          record[:files][File.basename(path)] = { sha256: digest, size: bytes.bytesize }
        end
        ledger = File.join(directory, 'ledger.json')
        lambda do |progress|
          progress[:ledger] = ledger
          record[:deletion] = progress
          record[:deleted] = progress[:state] == 'committed'
          deleted = progress[:deleted_paths].any? { |path| path.end_with?("/#{id}.jsonl") }
          atomic_publish(path: ledger, bytes: JSON.generate(state: progress[:state], dry_run: false, records: [record], deleted_ids: deleted ? [id] : []))
        end
      end

      private_class_method def self.atomic_publish(opts = {})
        path = opts[:path]
        temporary = "#{path}.#{SecureRandom.hex(12)}.tmp"
        identity = nil
        File.open(temporary, File::WRONLY | File::CREAT | File::EXCL | File::NOFOLLOW, 0o600) do |file|
          identity = [file.stat.dev, file.stat.ino]
          file.write(opts[:bytes])
          file.flush
          file.fsync
          raise IOError, 'Atomic temporary changed' unless File.identical?(file, temporary)

          File.rename(temporary, path)
          File.open(File.dirname(path), File::RDONLY, &:fsync)
        end
      ensure
        remove_owned_temporary(path: temporary, identity: identity) if identity
      end

      # Supported Method Parameters::
      #   stats = PWN::AI::Sessions.stats
      public_class_method def self.stats
        sessions = list(include_hidden: true)
        {
          total_sessions: sessions.size,
          total_lines: sessions.sum { |s| s[:lines] },
          oldest: sessions.last ? sessions.last[:mtime] : nil,
          newest: sessions.first ? sessions.first[:mtime] : nil
        }
      end

      # Supported Method Parameters::
      #   result = PWN::AI::Sessions.lean!(
      #     dry_run: 'optional - Boolean (default false)',
      #     retain_days: 'optional - drop unreferenced older than this',
      #     hot_days: 'optional - always keep newer than this',
      #     max_files: 'optional - soft file cap after protections',
      #     current_session_id: 'optional - never delete this id'
      #   )
      #
      # Reference-protect sessions cited by gold learning outcomes and open
      # mistakes. Delete stubs and aged unreferenced files. Compact oversized
      # tool/assistant content on kept cold transcripts.
      public_class_method def self.lean!(opts = {})
        dry = opts[:dry_run] ? true : false
        retain_days = (opts[:retain_days] || RETAIN_DAYS).to_f
        hot_days = (opts[:hot_days] || HOT_DAYS).to_f
        max_files = (opts[:max_files] || MAX_FILES).to_i
        tool_max = (opts[:tool_content_max] || TOOL_CONTENT_MAX).to_i
        asst_max = (opts[:assistant_content_max] || ASSISTANT_CONTENT_MAX).to_i
        current = opts[:current_session_id].to_s
        current = PWN::Config::Env.dig(:ai, :session_id).to_s if current.empty? && defined?(PWN::Config::Env)

        dir = SESSIONS_DIR
        files = Dir.glob(File.join(dir, '*.jsonl'))
        before_bytes = files.sum { |f| File.size(f) }
        now = Time.now.utc

        protect = protected_session_ids(
          current_session_id: current,
          hot_days: hot_days,
          retain_days: retain_days,
          now: now
        )

        deleted = []
        compacted = []
        protected_n = 0
        skipped = {}
        partial_deletions = []
        remove = lambda do |entry|
          delete(session_id: entry[:id], current_session_id: current, hot_days: hot_days) unless dry
          deleted << entry[:id]
        rescue PartialDeletion => e
          partial_deletions << e.result
          deleted << entry[:id] if e.result[:deleted_paths].include?(entry[:path])
        rescue IOError, RuntimeError, SystemCallError => e
          skipped[entry[:id]] = e.class.name
        end

        # Classify
        entries = files.map do |path|
          id = File.basename(path, '.jsonl')
          mtime = File.mtime(path).utc
          age = (now - mtime) / 86_400.0
          size = File.size(path)
          pinned = protect.include?(id) || age <= hot_days
          protected_n += 1 if pinned
          { id: id, path: path, age: age, size: size, pinned: pinned, mtime: mtime }
        end

        # Delete stubs and aged unreferenced
        entries.each do |e|
          next if e[:pinned]

          stub = e[:size] < MIN_STUB_BYTES && stub_session?(path: e[:path])
          aged = e[:age] > retain_days
          next unless stub || aged

          remove.call(e)
        end

        # Refresh remaining after deletes
        remaining = entries.reject { |e| deleted.include?(e[:id]) }

        # Enforce max_files on unpinned oldest-first
        if remaining.size > max_files
          unpinned = remaining.reject { |e| e[:pinned] }.sort_by { |e| e[:mtime] }
          over = remaining.size - max_files
          unpinned.first(over).each do |e|
            remove.call(e)
            remaining.delete(e) if deleted.include?(e[:id])
          end
        end

        # Compact large/cold kept files
        remaining.each do |e|
          next if e[:pinned]
          next if e[:age] <= hot_days && e[:size] < COMPACT_SIZE_FLOOR
          next if e[:size] < COMPACT_SIZE_FLOOR && e[:age] <= retain_days

          changed = compact_transcript!(
            path: e[:path],
            tool_max: tool_max,
            asst_max: asst_max,
            dry_run: dry
          )
          compacted << e[:id] if changed
        end

        after_files = Dir.glob(File.join(dir, '*.jsonl'))
        after_bytes = after_files.sum { |f| File.size(f) }

        {
          state: if partial_deletions.empty?
                   dry ? 'planned' : 'committed'
                 else
                   'interrupted'
                 end,
          partial_deletions: partial_deletions,
          deleted: deleted.length,
          deleted_ids: deleted.first(30),
          compacted: compacted.length,
          compacted_ids: compacted.first(30),
          skipped: skipped,
          protected: protected_n,
          remaining: after_files.size,
          bytes_before: before_bytes,
          bytes_after: dry ? before_bytes : after_bytes,
          dry_run: dry
        }
      end

      # Build the pin set from learning gold + open mistakes + hot files + current.
      public_class_method def self.protected_session_ids(opts = {})
        now = opts[:now] || Time.now.utc
        hot_days = (opts[:hot_days] || HOT_DAYS).to_f
        pins = {}
        references = dependency_index
        references[:dependencies].each_key { |id| pins[id] = true }
        references[:session_errors].each_key { |id| pins[id] = true }
        Dir.glob(File.join(SESSIONS_DIR, '*.jsonl')).each { |path| pins[File.basename(path, '.jsonl')] = true } if references[:errors].any?
        pins[opts[:current_session_id].to_s] = true unless opts[:current_session_id].to_s.empty?

        # Activity is a pin, but callers already holding the exclusive cleanup
        # lease omit their own lock from this probe and still recheck dependencies.
        Dir.glob(File.join(SESSIONS_DIR, '*.jsonl')).each do |path|
          id = File.basename(path, '.jsonl')
          age = (now - File.mtime(path).utc) / 86_400.0
          pins[id] = true if age <= hot_days || (opts[:include_activity] != false && active?(session_id: id))
        end

        # Learning gold
        learn_file = File.join(Dir.home, '.pwn', 'learning.jsonl')
        if File.exist?(learn_file)
          File.foreach(learn_file) do |line|
            r = JSON.parse(line, symbolize_names: true)
            sid = r[:session_id].to_s
            next if sid.empty?
            next if r.key?(:evidence_ref) && PWN::AI::Agent::Learning::Learning.evidence_complete?(row: r)

            gold = r[:success] == true && (
              !r.key?(:score) || r[:score].to_f >= GOLD_MIN_SCORE
            )
            pins[sid] = true if gold || r.key?(:evidence_ref)
          rescue StandardError
            next
          end
        end

        # Mistake retention is already classified by the shared reader-based
        # dependency index above; do not re-pin occurrence provenance here.

        pins.keys.reject(&:empty?)
      end

      private_class_method def self.stub_session?(opts = {})
        path = opts[:path]
        return true unless File.exist?(path)

        rows = File.readlines(path).map do |l|
          JSON.parse(l, symbolize_names: true)
        rescue StandardError
          nil
        end.compact
        substantive = rows.any? do |e|
          role = e[:role].to_s
          %w[user assistant].include?(role) && e[:content].to_s.strip.length > 20
        end
        !substantive
      rescue StandardError
        true
      end

      private_class_method def self.compact_transcript!(opts = {})
        return with_dependency_locks { compact_transcript!(opts) } unless opts[:dry_run] || dependency_locks_owned?

        path = opts[:path]
        tool_max = opts[:tool_max] || TOOL_CONTENT_MAX
        asst_max = opts[:assistant_content_max] || opts[:asst_max] || ASSISTANT_CONTENT_MAX
        dry = opts[:dry_run] ? true : false
        return false unless File.exist?(path)

        id = File.basename(path, '.jsonl')
        return false if dry && active?(session_id: id)

        unless dry
          lease = File.open(support_path(kind: :lease, session_id: id), File::RDWR | File::CREAT | File::NOFOLLOW, 0o600) # rubocop:disable Style/FileOpen -- exclusive maintenance lease closed in ensure
          return false unless lease.flock(File::LOCK_EX | File::LOCK_NB)

          writer = File.open("#{path}.write.lock", File::RDWR | File::CREAT | File::NOFOLLOW, 0o600) # rubocop:disable Style/FileOpen -- held through atomic replace; ensure closes it
          writer.flock(File::LOCK_EX)
        end
        return false if protected_session_ids(hot_days: 0, include_activity: dry).include?(id)

        lines = File.readlines(path)
        rows = lines.map { |line| JSON.parse(line, symbolize_names: true) }
        return false if rows.empty?

        # Preserve last assistant fully-ish; compact tools and older assistants
        last_asst_i = rows.rindex { |e| e[:role].to_s == 'assistant' }
        changed = false
        rows.each_with_index do |e, i|
          clean = PWN::Redaction.redact(value: e)
          changed = true if clean != e
          e.replace(clean)
          role = e[:role].to_s
          content = e[:content].to_s
          if role == 'tool' && content.bytesize > tool_max
            e[:content] = "#{content[0, tool_max]}…[compacted]"
            changed = true
          elsif role == 'assistant' && i != last_asst_i && content.bytesize > asst_max
            e[:content] = "#{content[0, asst_max]}…[compacted]"
            changed = true
          elsif role == 'assistant' && i == last_asst_i && content.bytesize > (asst_max * 2)
            e[:content] = "#{content[0, asst_max * 2]}…[compacted]"
            changed = true
          end
        end
        return changed if dry || !changed

        tmp = "#{path}.#{SecureRandom.hex(12)}.tmp"
        identity = nil
        File.open(tmp, File::WRONLY | File::CREAT | File::EXCL | File::NOFOLLOW, 0o600) do |f|
          identity = [f.stat.dev, f.stat.ino]
          f.flock(File::LOCK_EX)
          rows.each { |e| f.puts(JSON.generate(e)) }
          f.flush
          f.fsync
        end
        File.rename(tmp, path)
        File.open(File.dirname(path), File::RDONLY, &:fsync)
        true
      ensure
        remove_owned_temporary(path: tmp, identity: identity) if identity
        writer&.close
        deactivate(lease: lease)
      end

      # Author(s):: 0day Inc. <support@0dayinc.com>

      public_class_method def self.export(opts = {})
        sid = opts[:session_id].to_s
        raise 'ERROR: session_id required' if sid.empty?

        src = File.join(sessions_dir, "#{sid}.jsonl")
        transcript = load(session_id: sid)
        raise "Session #{sid} not found" if transcript.empty? && !File.exist?(src)

        dir = File.join(Dir.home, '.pwn', 'exports')
        FileUtils.mkdir_p(dir)
        raise IOError, 'Unsafe session export directory' unless File.realpath(dir) == File.expand_path(dir)

        dest = File.join(dir, "#{sid}.tar.gz")
        archive = File.join(dir, ".#{sid}.#{SecureRandom.hex(12)}.tmp")
        archive_file = File.open(archive, File::RDWR | File::CREAT | File::EXCL | File::NOFOLLOW, 0o600) # rubocop:disable Style/FileOpen -- reserved through tar and atomic publication
        archive_identity = [archive_file.stat.dev, archive_file.stat.ino]
        archive_file.flock(File::LOCK_EX)
        manifest = {}
        Dir.mktmpdir do |tmp|
          lines = transcript.map { |row| JSON.generate(PWN::Redaction.redact(value: row)) }
          body = "#{lines.join("\n")}\n"
          manifest[File.basename(src)] = Digest::SHA256.hexdigest(body)
          File.write(File.join(tmp, File.basename(src)), body)
          eng = opts[:engagement_id].to_s
          unless eng.empty? && opts[:engagement] != true
            rendered = PWN::Triage::Findings.render(dir_path: tmp, report_name: 'findings') if defined?(PWN::Triage::Findings)
            Array(rendered&.values).each do |p|
              next unless p.to_s != '' && File.file?(p.to_s)

              manifest[File.basename(p)] = Digest::SHA256.file(p).hexdigest
            end
          end
          File.write(File.join(tmp, 'manifest.json'), JSON.generate(manifest))
          raise IOError, 'Session export tar failed' unless system('tar', '-czf', '-', '-C', tmp, '.', out: archive_file)
          raise IOError, 'Session export temporary changed' unless File.identical?(archive_file, archive)

          archive_file.flush
          archive_file.fsync
          File.rename(archive, dest)
        end
        { path: dest, session_id: sid, manifest: manifest }
      ensure
        archive_file&.close
        remove_owned_temporary(path: archive, identity: archive_identity) if archive_identity
      end

      public_class_method def self.retain(opts = {})
        return with_dependency_locks { retain(opts) } unless dependency_locks_owned?

        days = (opts[:days] || 90).to_i
        cutoff = Time.now - (days * 86_400)
        records = []
        pins = protected_session_ids(hot_days: 0)
        Dir[File.join(sessions_dir, '*.jsonl')].each do |path|
          id = File.basename(path, '.jsonl')
          next if pins.include?(id) || File.mtime(path) > cutoff

          File.open(support_path(kind: :lease, session_id: id), File::RDWR | File::CREAT | File::NOFOLLOW, 0o600) do |lock|
            next unless lock.flock(File::LOCK_EX | File::LOCK_NB)
            next unless File.file?(path) && File.mtime(path) <= cutoff
            next if protected_session_ids(hot_days: 0, include_activity: false).include?(id)

            records << retain_transcript(path: path, session_id: id)
          end
        end
        { deleted: 0, gzipped: records.count { |row| row[:state] == 'committed' }, days: days, records: records }
      end

      private_class_method def self.retain_transcript(opts = {})
        path = opts[:path]
        id = opts[:session_id]
        archive = "#{path}.gz"
        directory = File.join(Dir.home, '.pwn', 'maintenance', 'retention')
        ancestor = directory
        ancestor = File.dirname(ancestor) until File.exist?(ancestor) || File.symlink?(ancestor)
        raise IOError, 'Unsafe retention journal directory' unless File.realpath(ancestor) == File.expand_path(ancestor)

        FileUtils.mkdir_p(directory, mode: 0o700)
        ledger = File.join(directory, "#{Digest::SHA256.hexdigest(path)}.json")
        source_hash = Digest::SHA256.file(path).hexdigest
        report = { id: id, state: 'prepared', ledger: ledger }
        if File.exist?(archive) || File.symlink?(archive)
          raise IOError, 'Unowned retention archive' unless File.file?(ledger) && !File.symlink?(ledger)

          record = JSON.parse(File.binread(ledger), symbolize_names: true)
          raise IOError, 'Unverified retention archive' unless record[:version] == 1 && record[:path] == path && record[:source_sha256] == source_hash &&
                                                               record[:archive] == archive && !File.symlink?(archive) && File.file?(archive) &&
                                                               [File.stat(archive).dev, File.stat(archive).ino] == record[:identity] && Digest::SHA256.file(archive).hexdigest == record[:sha256]

          owned_record = true
        else
          lines = File.readlines(path)
          keep = lines.length <= 40 ? lines : lines.first(20) + lines.last(20)
          temporary = "#{path}.#{SecureRandom.hex(12)}.tmp"
          identity = nil
          File.open(temporary, File::WRONLY | File::CREAT | File::EXCL | File::NOFOLLOW, 0o600) do |file|
            identity = [file.stat.dev, file.stat.ino]
            file.flock(File::LOCK_EX)
            gz = Zlib::GzipWriter.new(file)
            begin
              keep.each { |line| gz.write("#{JSON.generate(PWN::Redaction.redact(value: JSON.parse(line)))}\n") }
              gz.finish
              file.flush
              file.fsync
            ensure
              gz.close unless gz.closed?
            end
          end
          record = { version: 1, state: 'prepared', path: path, source_sha256: source_hash, archive: archive,
                     temporary: temporary, identity: identity, sha256: Digest::SHA256.file(temporary).hexdigest }
          atomic_publish(path: ledger, bytes: JSON.generate(record))
          owned_record = true
          File.link(temporary, archive) # No-clobber publication, even for unrelated valid gzip files.
          File.open(File.dirname(archive), File::RDONLY, &:fsync)
        end
        record[:state] = 'published'
        atomic_publish(path: ledger, bytes: JSON.generate(record))
        raise IOError, 'Retention source changed' unless Digest::SHA256.file(path).hexdigest == source_hash

        File.delete(path)
        File.open(File.dirname(path), File::RDONLY, &:fsync)
        record[:state] = 'committed'
        atomic_publish(path: ledger, bytes: JSON.generate(record))
        report.merge(state: 'committed')
      rescue StandardError => e
        # A published verified archive is recoverable; unknown/preexisting archives
        # are explicit conflicts. Neither outcome may starve later candidates.
        state = owned_record ? 'interrupted' : 'conflict'
        if owned_record
          record[:state] = 'interrupted'
          record[:error] = e.class.name
          begin
            atomic_publish(path: ledger, bytes: JSON.generate(record))
          rescue StandardError => journal_error
            report[:journal_error] = journal_error.class.name
          end
        end
        (report || { id: id, ledger: ledger }).merge(state: state, error: e.class.name)
      ensure
        remove_owned_temporary(path: temporary, identity: identity) if identity
        remove_owned_temporary(path: record[:temporary], identity: record[:identity]) if owned_record && record[:state] == 'committed' && record[:temporary].to_s.match?(/\A#{Regexp.escape(path)}\.[0-9a-f]{24}\.tmp\z/)
      end

      private_class_method def self.remove_owned_temporary(opts = {})
        path = opts[:path]
        identity = opts[:identity]
        return unless path && identity && File.exist?(path) && !File.symlink?(path)

        File.open(path, File::RDONLY | File::NOFOLLOW) do |file|
          next unless file.flock(File::LOCK_EX | File::LOCK_NB) && File.identical?(file, path) && [file.stat.dev, file.stat.ino] == identity

          File.unlink(path)
        end
      rescue IOError, SystemCallError
        nil
      end

      public_class_method def self.redact(opts = {})
        PWN::Redaction.redact(value: opts[:content])
      end

      public_class_method def self.authors
        "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
      end

      # Display Usage for this Module
      public_class_method def self.help
        puts "USAGE:
          # Run sessions dir and return its result
          #{self}.sessions_dir(read_only: 'optional - resolve the session directory without creating it')

          # Run list and return its result
          #{self}.list(include_hidden: 'optional - include unretained sessions for diagnostics and explicit resume', current_session_id: 'optional - include this active session regardless of naming classification', references: 'optional - precomputed structural dependency index')

          # Resolve housekeeping paths with legacy compatibility.
          #{self}.support_path(kind: 'required - metadata, lease, owner or trace', session_id: 'required - support record identifier', read_only: 'optional - resolve without creating session or support directories')

          # Page retained sessions separately from global store diagnostics.
          #{self}.catalog(offset: 'optional - nonnegative retained session offset, omitted selects newest page', limit: 'optional - page size from one to 200, defaults 25 plus active row if outside page', current_session_id: 'optional - active session id always included without granting retention')

          # Classify retention without confusing global store uncertainty with session errors.
          #{self}.retention_status(session_id: 'required - canonical session identifier', references: 'optional - precomputed dependency index')

          # Index exact dependency file paths and uncertain stores for cleanup and listing.
          #{self}.dependency_index

          # Serialize reference checks and mutation with cooperating publishers.
          #{self}.with_dependency_locks(dry_run: 'optional - yield without creating or acquiring locks for read-only plans', backup: 'optional - acquire the backup transaction before other dependency locks') { ... }

          # Hold a shared per-session OS lease until deactivate or process exit.
          #{self}.activate(
            session_id: 'required - stable transcript identifier for activity ownership',
            creating: 'optional - allow creation under the lease; default false'
          )

          # Release exactly the supplied lease, preserving other owners.
          #{self}.deactivate(lease: 'required - handle returned by activate')

          # Probe kernel lease ownership, ignoring stale marker contents.
          #{self}.active?(session_id: 'required - stable transcript identifier for activity ownership')

          # Run create and return its result
          #{self}.create(
            title: 'optional - human title, capped at seven whitespace-separated words',
            source: 'optional - e.g. pwn-ai (defaults to pwn-ai)',
            id: 'optional - fixed session id (tests / replay); default timestamp_hex',
            active: 'optional - return an owned lease with the new session; default false'
          )

          # Run append and return its result
          #{self}.metadata(session_id: 'required - stable session id')

          # Classify strict persisted LLM title provenance without provider calls.
          #{self}.title_status(session_id: 'required - canonical session ID')

          # Resolve a unique exact title or stable id.
          #{self}.resolve(identifier: 'required - exact session title or id')

          # Seed a title from the first submitted request without provider calls.
          #{self}.provisional_title(
            session_id: 'required - stable session id',
            request: 'required - first submitted request'
          )

          # Update a rolling conversation summary and title off the input thread.
          #{self}.refresh_title(session_id: 'required - stable session id to summarize', ai_config: 'optional - captured active provider configuration; defaults current ai settings', on_error: 'optional - callback receiving only error class; persisted metadata and cursor stay unchanged on failure')

          # Run append and return its result
          #{self}.append(
            session_id: 'required - session id value consumed by #append',
            role: 'optional - user|assistant|system|observation',
            content: 'optional - the message or obs'
          )

          # Run load and return its result
          #{self}.load(
            session_id: 'optional - session id value consumed by #load'
          )

          # Newest session that is not exclude_session_id (the prior pwn-ai run)
          #{self}.previous_id(
            exclude_session_id: 'optional - current session to skip'
          )

          # Search prior session transcripts for query terms. Current session is
          #{self}.recall(
            query: 'optional - substring / tokens to match',
            exclude_session_id: 'optional - skip this id (current session)',
            include_current: 'optional - Boolean include excluded id (default false)',
            limit: 'optional - max hits (default 12)',
            max_files: 'optional - newest files to scan (default 40)',
            truncate: 'optional - chars per hit (default 280)',
            target: 'optional - IP, host, or token that must appear in the hit'
          )

          # Run to response history and return its result
          #{self}.to_response_history(
            session_id: 'optional - session id value consumed by #to_response_history'
          )

          # Current-session conversation for the next LLM call. User + assistant
          #{self}.to_llm_messages(
            session_id: 'optional - session id value consumed by #to_llm_messages',
            max_chars: 'optional - max chars value consumed by #to_llm_messages',
            skip_request: 'optional - skip request value consumed by #to_llm_messages'
          )

          # Refuses deletion of pinned sessions (hot/gold/mistake/current) unless force:true
          #{self}.delete(
            session_id: 'required - session id value consumed by #delete',
            force: 'optional - Boolean bypass pin policy (default false)',
            current_session_id: 'optional - current session id value consumed by #delete',
            hot_days: 'optional - hot-file protection window, defaults HOT_DAYS',
            cleanup_lock: 'optional - already-held per-session exclusive cleanup lock',
            deletion_progress: 'optional - coordinator callback persisting prepared and per-file deletion states with its verified recovery backup'
          )

          # Run stats and return its result
          #{self}.stats

          # Run lean and return its result
          #{self}.lean!(
            dry_run: 'optional - Boolean (default false)',
            retain_days: 'optional - drop unreferenced older than this',
            hot_days: 'optional - always keep newer than this',
            max_files: 'optional - soft file cap after protections',
            current_session_id: 'optional - never delete this id',
            tool_content_max: 'optional - tool content max value consumed by #lean!',
            assistant_content_max: 'optional - assistant content max value consumed by #lean!'
          )

          # Build the pin set from learning gold + open mistakes + hot files + current
          #{self}.protected_session_ids(
            now: 'optional - now value consumed by #protected_session_ids (defaults to Time.now.utc)',
            hot_days: 'optional - hot days value consumed by #protected_session_ids',
            retain_days: 'optional - retain days value consumed by #protected_session_ids',
            include_activity: 'optional - include held activity leases; default true, false only while the caller holds an exclusive cleanup lease',
            current_session_id: 'optional - current session id value consumed by #protected_session_ids'
          )

          # Replace secrets in transcript text with [REDACTED:kind:sha256-8].
          #{self}.redact(
            content: 'required - string to redact before persisting'
          )

          # Pack a session jsonl plus artifacts into ~/.pwn/exports/<id>.tar.gz.
          #{self}.export(
            session_id: 'required - session id to export',
            engagement_id: 'optional - include findings SARIF/md/json in the tarball',
            engagement: 'optional - Boolean include findings even without an id'
          )

          # Delete session jsonl files older than days (defaults to 90).
          #{self}.retain(
            days: 'optional - age in days after which transcripts are removed'
          )

          # Print the AUTHOR(S) string for this module.
          #{self}.authors
        "
        constants.sort
      end
    end
  end
end
