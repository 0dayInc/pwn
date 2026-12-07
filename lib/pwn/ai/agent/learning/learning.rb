# frozen_string_literal: true

require 'json'
require 'fileutils'
require 'time'
require 'digest'
require 'securerandom'

module PWN
  module AI
    module Agent
      module Learning
        # PWN::AI::Agent::Learning::Learning is the self-improvement engine that closes
        # the pwn-ai feedback loop. It captures task outcomes, mines session
        # transcripts for durable lessons, promotes successful workflows into
        # reusable skills, and keeps ~/.pwn lean (memory + learning.jsonl +
        # mistakes + sessions) so the agent gets sharper over time instead of
        # accumulating noise.
        #
        # Data flows:
        #   Loop.run --(tool telemetry)--> Metrics.record
        #   Loop.run --(final answer)----> Learning.auto_introspect (opt-in)
        #     auto_introspect --(throttled)--> Learning.gc_stores!  # ~/.pwn lean
        #   model    --(tool calls)------> learning_note_outcome / _distill_skill
        #   PromptBuilder <----------------- Learning.to_context + Metrics.to_context
        #
        # Everything is file-backed under ~/.pwn so it survives across REPL
        # restarts and is shared by every future session.
        module Learning
          LEARNING_FILE      = File.join(Dir.home, '.pwn', 'learning.jsonl')
          DISPUTED_FILE      = File.join(Dir.home, '.pwn', 'learning', 'disputed.jsonl')
          LESSONS_FILE       = File.join(Dir.home, '.pwn', 'lessons.json')
          FINETUNE_DIR       = File.join(Dir.home, '.pwn', 'finetune')
          EVIDENCE_ANNOTATION_VERSION = 2
          # Evidence is immutable; provenance is not permission to remove a session.
          # All readers validate the content hash and full-snapshot contract first.
          public_class_method def self.evidence_transcript(opts = {})
            row = opts[:row].transform_keys(&:to_sym)
            ref = row[:evidence_ref]
            raise IOError, 'Missing learning evidence reference' unless ref.is_a?(Hash)

            ref = ref.transform_keys(&:to_sym)
            hash = ref[:sha256]
            sid = row[:session_id]
            raise IOError, 'Invalid learning evidence reference' unless ref[:version] == 1 && hash.is_a?(String) && hash.match?(/\A[0-9a-f]{64}\z/) && ref[:id] == hash && sid.is_a?(String) && sid.match?(PWN::AI::Sessions::SESSION_ID)

            path = File.join(File.dirname(LEARNING_FILE), 'learning', 'evidence', "#{hash}.json")
            body = evidence_read(path: path)
            raise IOError, 'Learning evidence checksum mismatch' unless Digest::SHA256.hexdigest(body) == hash

            data = JSON.parse(body, symbolize_names: true)
            rows = data[:transcript]
            valid = data[:version] == 1 && data[:kind] == 'full_session_snapshot' && data[:session_id] == sid &&
                    rows.is_a?(Array) && !rows.empty? && rows.all?(Hash) && data[:row_count] == rows.length &&
                    data[:source_sha256].to_s.match?(/\A[0-9a-f]{64}\z/) && data[:redaction] == 'PWN::Redaction.redact'
            raise IOError, 'Incomplete learning evidence' unless valid

            rows
          rescue JSON::ParserError, SystemCallError, TypeError, NoMethodError
            raise IOError, 'Unreadable learning evidence'
          end

          # Return a verified immutable snapshot, never arbitrary provenance paths.
          public_class_method def self.session_evidence(opts = {})
            sid = opts[:session_id].to_s
            return nil unless sid.match?(PWN::AI::Sessions::SESSION_ID) && File.file?(LEARNING_FILE)

            rows = evidence_read(path: LEARNING_FILE).lines.map { |line| JSON.parse(line, symbolize_names: true) }
            refs = rows.select { |row| row.is_a?(Hash) && row[:session_id] == sid && row.key?(:evidence_ref) }
            return nil if refs.empty?

            # A single migration snapshots all outcomes for a session together.
            # Divergent snapshots cannot be silently chosen for legacy ID-only callers.
            transcripts = refs.map { |row| evidence_transcript(row: row) }.uniq
            raise IOError, 'Ambiguous learning evidence snapshots' unless transcripts.length == 1

            transcripts.first
          rescue JSON::ParserError
            raise IOError, 'Malformed learning evidence index'
          rescue IOError
            warn '[pwn-ai/learning] Retained evidence is unavailable or ambiguous; no transcript context was substituted. Check evidence integrity before training or evaluation.'
            raise
          end

          # A marker alone never releases retention; changed live sources stay pinned.
          public_class_method def self.evidence_complete?(opts = {})
            row = opts[:row].transform_keys(&:to_sym)
            transcript = evidence_transcript(row: row)
            sid = row[:session_id]
            path = File.join(PWN::AI::Sessions::SESSIONS_DIR, "#{sid}.jsonl")
            return true unless File.exist?(path) || File.symlink?(path)

            ref = row[:evidence_ref].transform_keys(&:to_sym)
            artifact = File.join(File.dirname(LEARNING_FILE), 'learning', 'evidence', "#{ref[:sha256]}.json")
            data = JSON.parse(evidence_read(path: artifact))
            source = evidence_read(path: path)
            source_rows = source.lines.map { |line| JSON.parse(line, symbolize_names: true) }
            Digest::SHA256.hexdigest(source) == data['source_sha256'] && PWN::Redaction.redact(value: source_rows) == transcript
          rescue IOError, SystemCallError, JSON::ParserError, TypeError, NoMethodError
            false
          end

          # Plan by default; no provider calls, vault reads, transcript logging or deletion.
          public_class_method def self.migrate_evidence(opts = {})
            dry = opts[:dry_run] != false
            max_sessions = opts[:max_sessions]
            stop = opts[:stop]
            raise ArgumentError, 'max_sessions must be positive' if max_sessions && (!max_sessions.is_a?(Integer) || max_sessions <= 0)

            leases = []
            lock = learning_lock(nonblocking: opts[:nonblocking]) unless dry
            return { dry_run: false, deferred: 'learning_writer_active', migrated_rows: 0 } if lock == :busy

            original = File.exist?(LEARNING_FILE) ? evidence_read(path: LEARNING_FILE) : ''
            malformed = 0
            rows = original.lines.filter_map do |line|
              row = JSON.parse(line, symbolize_names: true)
              raise JSON::ParserError unless row.is_a?(Hash)

              row
            rescue JSON::ParserError
              malformed += 1
              nil
            end

            report = { dry_run: dry, rows: rows.length, malformed_rows: malformed, session_refs: 0, migratable_sessions: 0,
                       missing_sessions: 0, malformed_sessions: 0, malformed_refs: 0, verified_rows: 0,
                       estimated_source_bytes: 0, migrated_rows: 0, deferred_active_sessions: 0 }
            snapshots = {}
            rows.each do |row|
              if stop&.call || (max_sessions && report[:migratable_sessions] >= max_sessions)
                report[:bounded] = true
                break
              end
              sid = row[:session_id]
              next if sid.nil? || sid == ''

              report[:session_refs] += 1
              unless sid.is_a?(String) && sid.match?(PWN::AI::Sessions::SESSION_ID)
                report[:malformed_refs] += 1
                next
              end
              if row.key?(:evidence_ref)
                report[evidence_complete?(row: row) ? :verified_rows : :malformed_refs] += 1
                next
              end
              next if snapshots.key?(sid)

              path = File.join(PWN::AI::Sessions::SESSIONS_DIR, "#{sid}.jsonl")
              snapshots[sid] = nil
              unless File.exist?(path) || File.symlink?(path)
                report[:missing_sessions] += 1
                next
              end
              begin
                # Keep the permanent exclusive lease through index publication;
                # a point-in-time active? check alone races subsequent activation.
                if dry
                  if PWN::AI::Sessions.active?(session_id: sid)
                    report[:deferred_active_sessions] += 1
                    next
                  end
                else
                  lease = File.open(PWN::AI::Sessions.support_path(kind: :lease, session_id: sid), File::RDWR | File::CREAT | File::NOFOLLOW, 0o600) # rubocop:disable Style/FileOpen -- released together after commit
                  leases << lease
                  unless lease.flock(File::LOCK_EX | File::LOCK_NB)
                    lease.close
                    report[:deferred_active_sessions] += 1
                    next
                  end
                end
                body = evidence_read(path: path)
                transcript = body.lines.map { |line| JSON.parse(line, symbolize_names: true) }
                raise IOError, 'Malformed source transcript' if transcript.empty? || !transcript.all?(Hash)

                payload = JSON.generate(version: 1, kind: 'full_session_snapshot', session_id: sid,
                                        source_sha256: Digest::SHA256.hexdigest(body), row_count: transcript.length,
                                        redaction: 'PWN::Redaction.redact', transcript: PWN::Redaction.redact(value: transcript))
                hash = Digest::SHA256.hexdigest(payload)
                snapshots[sid] = { body: payload, source: body, path: path, ref: { version: 1, id: hash, sha256: hash } }
                report[:migratable_sessions] += 1
                report[:estimated_source_bytes] += body.bytesize
              rescue IOError, SystemCallError, JSON::ParserError
                report[:malformed_sessions] += 1
              end
            end
            index = PWN::AI::Sessions.dependency_index
            eligible = snapshots.select { |_sid, snapshot| snapshot }.keys
            releasable = eligible.select do |sid|
              rows.select { |row| row[:session_id] == sid }.all? { |row| !row.key?(:evidence_ref) || evidence_complete?(row: row) }
            end
            report[:unique_session_refs] = rows.filter_map { |row| row[:session_id] if row[:session_id].is_a?(String) && row[:session_id].match?(PWN::AI::Sessions::SESSION_ID) }.uniq.length
            report[:estimated_artifact_bytes] = snapshots.values.compact.sum { |snapshot| snapshot[:body].bytesize }
            report[:backup_bytes] = original.bytesize
            report[:migratable_rows] = rows.count { |row| !row.key?(:evidence_ref) && snapshots[row[:session_id]] }
            report[:remaining_dependency_sessions] = index[:dependencies].count do |sid, paths|
              !releasable.include?(sid) || paths.any? { |path| path != LEARNING_FILE }
            end
            report[:remaining_dependency_edges] = index[:dependencies].sum { |sid, paths| paths.count { |path| path != LEARNING_FILE || !releasable.include?(sid) } }
            report[:remaining_existing_dependency_sessions] = index[:dependencies].count do |sid, paths|
              File.file?(File.join(PWN::AI::Sessions::SESSIONS_DIR, "#{sid}.jsonl")) &&
                (!releasable.include?(sid) || paths.any? { |path| path != LEARNING_FILE })
            end
            report[:already_missing_dependency_sessions] = index[:dependencies].count { |sid, _paths| !File.file?(File.join(PWN::AI::Sessions::SESSIONS_DIR, "#{sid}.jsonl")) }
            report[:dependency_errors] = index[:errors].length
            return report.merge(aborted: true) if malformed.positive?
            return report if dry || eligible.empty?

            evidence_commit(rows: rows, original: original, snapshots: snapshots, report: report)
          ensure
            leases&.each { |lease| lease.close unless lease.closed? }
            learning_unlock(lock: lock) if lock && lock != :busy
          end

          private_class_method def self.evidence_read(opts = {})
            path = opts[:path]
            raise IOError, 'Unsafe evidence path' unless File.file?(path) && File.realpath(path) == File.expand_path(path)

            File.binread(path)
          end

          # Copy-on-write PRM metadata; never rewrite supporting actions/results.
          public_class_method def self.annotate_evidence(opts = {})
            sid = opts[:session_id].to_s
            rewards = opts[:rewards]
            raise ArgumentError, 'Invalid evidence annotation' unless sid.match?(PWN::AI::Sessions::SESSION_ID) && rewards.is_a?(Array) && rewards.all? { |reward| reward.nil? || (reward.is_a?(Integer) && [-1, 0, 1].include?(reward)) }

            lock = learning_lock
            original = evidence_read(path: LEARNING_FILE)
            rows = original.lines.map { |line| JSON.parse(line, symbolize_names: true) }
            row = rows.find { |entry| entry[:session_id] == sid && entry[:evidence_ref] }
            return { annotated: false } unless row

            transcript = session_evidence(session_id: sid)
            binding = opts[:binding]
            return { annotated: false, reason: :stale_binding } unless Reward.prm_binding_valid?(binding: binding, transcript: transcript, session_id: sid) && rewards.length == binding[:actions].length

            prior = row[:evidence_ref][:sha256]
            artifact = File.join(File.dirname(LEARNING_FILE), 'learning', 'evidence', "#{prior}.json")
            data = JSON.parse(evidence_read(path: artifact), symbolize_names: true)
            binding[:actions].each_with_index do |action, index|
              transcript[action[:row_index]][:step_reward] = rewards[index] unless rewards[index].nil?
            end
            return { annotated: false, unchanged: true } if transcript == data[:transcript]

            body = JSON.generate(data.merge(transcript: transcript, derived_from: prior, annotation: 'step_reward'))
            hash = Digest::SHA256.hexdigest(body)
            updated = rows.map { |entry| entry[:session_id] == sid ? entry.except(:evidence_ref) : entry }
            snapshot = { body: body, source: nil, path: File.join(PWN::AI::Sessions::SESSIONS_DIR, "#{sid}.jsonl"),
                         ref: { version: 1, id: hash, sha256: hash } }
            evidence_commit(rows: updated, original: original, snapshots: { sid => snapshot }, report: { migrated_rows: 0 }).merge(annotated: true, binding_sha256: Digest::SHA256.hexdigest(JSON.generate(binding)))
          ensure
            learning_unlock(lock: lock) if lock
          end

          # Roll back only an unchanged migration while every original source exists.
          public_class_method def self.rollback_evidence(opts = {})
            id = opts[:migration].to_s
            raise ArgumentError, 'Expected migration SHA-256 ID' unless id.match?(/\A[0-9a-f]{64}\z/)

            lock = learning_lock
            root = File.join(File.dirname(LEARNING_FILE), 'learning', 'migrations')
            path = File.join(root, "#{id}.json")
            record = JSON.parse(evidence_read(path: path), symbolize_names: true)
            backup = evidence_read(path: record[:backup] || File.join(root, "#{id}.backup.jsonl"))
            raise IOError, 'Invalid migration backup' unless record[:before_sha256] == id && Digest::SHA256.hexdigest(backup) == id

            current = evidence_read(path: LEARNING_FILE)
            return { restored: true, unchanged: true } if current == backup
            raise IOError, 'Learning changed since migration; refusing rollback' unless Digest::SHA256.hexdigest(current) == record[:after_sha256]

            current_rows = current.lines.map { |line| JSON.parse(line, symbolize_names: true) }
            backup.lines.each do |line|
              previous = JSON.parse(line, symbolize_names: true)
              if previous[:evidence_ref]
                evidence_transcript(row: previous)
                next
              end
              sid = previous[:session_id]
              row = current_rows.find { |entry| entry[:session_id] == sid && entry[:evidence_ref] }
              next unless row

              raise IOError, 'Restore source sessions before rollback' unless evidence_complete?(row: row) && File.file?(File.join(PWN::AI::Sessions::SESSIONS_DIR, "#{sid}.jsonl"))
            end
            return { dry_run: true, restored: false } if opts[:dry_run] == true

            evidence_write(path: LEARNING_FILE, body: backup)
            evidence_write(path: path, body: JSON.generate(record.merge(state: 'rolled_back')))
            { restored: true }
          ensure
            learning_unlock(lock: lock) if lock
          end

          private_class_method def self.evidence_write(opts = {})
            path = opts[:path]
            # Verification is byte equality, not Ruby's encoding-sensitive text equality.
            # Retag a copy only: do not transcode, normalize or scrub evidence/backups.
            body = opts[:body].b
            dir = File.dirname(path)
            ancestor = dir
            ancestor = File.dirname(ancestor) until File.exist?(ancestor) || File.symlink?(ancestor)
            raise IOError, 'Unsafe evidence ancestor' unless File.directory?(ancestor) && File.realpath(ancestor) == File.expand_path(ancestor)

            FileUtils.mkdir_p(dir, mode: 0o700)
            raise IOError, 'Unsafe evidence directory' unless File.realpath(dir) == File.expand_path(dir)
            raise IOError, 'Unsafe evidence target' if File.symlink?(path)

            tmp = "#{path}.#{SecureRandom.hex(12)}.tmp"
            File.open(tmp, File::WRONLY | File::CREAT | File::EXCL, 0o600) do |file|
              file.write(body)
              file.flush
              file.fsync
            end
            File.rename(tmp, path)
            File.open(dir, &:fsync)
            raise IOError, 'Evidence write verification failed' unless evidence_read(path: path) == body

            path
          ensure
            FileUtils.rm_f(tmp) if tmp
          end

          private_class_method def self.evidence_commit(opts = {})
            return PWN::Config::Backup.transaction { evidence_commit(opts) } unless PWN::Config::Backup.active?

            rows, original, snapshots, report = opts.values_at(:rows, :original, :snapshots, :report)
            root = File.join(File.dirname(LEARNING_FILE), 'learning')
            before_hash = Digest::SHA256.hexdigest(original)
            backup = PWN::Config::Backup.capture(path: LEARNING_FILE, label: 'learning-migration')
            raise IOError, 'Invalid migration backup' unless evidence_read(path: backup) == original

            rows.each do |row|
              snapshot = snapshots[row[:session_id]]
              next if row.key?(:evidence_ref) || snapshot.nil?

              ref = snapshot[:ref]
              path = File.join(root, 'evidence', "#{ref[:sha256]}.json")
              evidence_write(path: path, body: snapshot[:body]) unless File.exist?(path)
              row[:evidence_ref] = ref
              evidence_transcript(row: row)
              report[:migrated_rows] += 1
            end
            updated = rows.map { |row| "#{JSON.generate(row)}\n" }.join
            ledger = File.join(root, 'migrations', "#{before_hash}.json")
            record = { version: 1, state: 'prepared', backup: backup, before_sha256: before_hash,
                       after_sha256: Digest::SHA256.hexdigest(updated), migrated_rows: report[:migrated_rows] }
            evidence_write(path: ledger, body: JSON.generate(record))
            raise IOError, 'Learning changed during migration' unless evidence_read(path: LEARNING_FILE) == original

            snapshots.each_value do |snapshot|
              next unless snapshot

              if snapshot[:source].nil?
                raise IOError, 'Session appeared during evidence annotation' if File.exist?(snapshot[:path]) || File.symlink?(snapshot[:path])

                next
              end

              raise IOError, 'Session changed during migration' unless evidence_read(path: snapshot[:path]) == snapshot[:source]
            end
            evidence_write(path: LEARNING_FILE, body: updated)
            evidence_write(path: ledger, body: JSON.generate(record.merge(state: 'committed')))
            report.merge(ledger: ledger)
          end

          # Reentrant across note_outcome -> pruning; flock serializes cooperating processes.
          private_class_method def self.learning_lock(opts = {})
            key = :pwn_learning_write_lock
            owner = Thread.current[key]
            return nil if owner.is_a?(Hash) && owner[:pid] == Process.pid && owner[:thread] == Thread.current && !owner[:file].closed?
            raise IOError, 'Acquire the learning writer lock before the backup transaction' if PWN::Config::Backup.active?

            root = File.dirname(LEARNING_FILE)
            FileUtils.mkdir_p(root, mode: 0o700)
            path = File.join(root, '.learning-write.lock')
            raise IOError, 'Unsafe learning lock' if File.symlink?(path) || File.realpath(root) != File.expand_path(root)

            # Ownership transfers to the caller's ensure/learning_unlock.
            file = File.open(path, File::RDWR | File::CREAT | File::NOFOLLOW, 0o600) # rubocop:disable Style/FileOpen
            unless file.flock(File::LOCK_EX | (opts[:nonblocking] ? File::LOCK_NB : 0))
              file.close
              return :busy
            end
            Thread.current[key] = { pid: Process.pid, thread: Thread.current, file: file }
            file
          end

          private_class_method def self.learning_unlock(opts = {})
            file = opts[:lock]
            return unless file

            Thread.current[:pwn_learning_write_lock] = nil
            file.close
          end

          # P0 — post-answer introspect must not train "stop early" while
          # spending the iteration budget after the final. Soft cap skips
          # expensive stages (tool critic, PRM-LLM, reflect, extrospect);
          # hard cap keeps only note_outcome + judge(heuristic) + sentinel.
          INTROSPECT_SOFT_MS = 2_500
          INTROSPECT_HARD_MS = 8_000
          INTROSPECT_MIN_STAGES = %i[judge note_outcome fold_judge sentinel].freeze

          MAX_MEMORY_ENTRIES = 200
          # Lean outcome retention — keep gold RL signal, drop bulk auto noise.
          MAX_OUTCOME_ROWS = 800
          OUTCOME_RETAIN_DAYS = 45
          OUTCOME_RECENT_DAYS = 14
          OUTCOME_DETAILS_MAX = 800
          GOLD_MIN_SCORE = 0.6
          EXEMPLARS_POOL_MIN = 200
          FAILURE_WINDOW_MIN = 200
          HIGH_VALUE_TAGS = %w[
            needs_human extro_verify sdr gqrx rl pwn-ai curriculum hindsight her
          ].freeze
          LOW_VALUE_ONLY_TAGS = %w[
            auto loop partial wrong solved offline_judge plan_cover_high
          ].freeze
          PRUNE_EVERY_N_APPENDS = 25

          # E3/P26 — only CVE-ids or software-name + full semver (x.y.z).
          # Two-part floats ("cap 0.2", "proxy 1.0", "judge 37.0") are RL
          # metric crumbs that were scraped by verify_as_reward and flooded
          # learning.jsonl with extro_verify :unknown failures.
          CLAIM_METRIC_WORDS = %w[
            cap share proxy judge success only now clears gap score rate mean
            brier overconf distrust trajectory_fraction handler orm prm delta
            limit window pct percent ms iter budget conf confidence n
            ruby python linux kernel host cwd e.g e.g.
          ].freeze
          CLAIM_RX = /
            CVE-\d{4}-\d{4,7}
            |
            \b
            (?!
              (?:cap|share|proxy|judge|success|only|now|clears|gap|score|rate|mean|
                 brier|overconf|distrust|trajectory_fraction|handler|orm|prm|delta|
                 limit|window|pct|percent|ms|iter|budget|conf|confidence|
                 ruby|python|linux|kernel|host|cwd|e\.g)
              \b
            )
            [A-Za-z][\w.+-]{2,}
            \s+
            v?\d+\.\d+\.\d+(?:[-+][\w.]+)?
            \b
          /x

          # Supported Method Parameters::
          # entry = PWN::AI::Agent::Learning::Learning.note_outcome(
          #   task: 'required - short description of what was attempted',
          #   success: 'required - Boolean, did the attempt achieve its goal',
          #   details: 'optional - free-form notes / error / evidence',
          #   session_id: 'optional - PWN::AI::Sessions id this outcome belongs to',
          #   tags: 'optional - Array of String labels for later retrieval'
          # )

          public_class_method def self.note_outcome(opts = {})
            lock = learning_lock
            lease, evidence_ref = source_ownership(session_id: opts[:session_id])
            task    = opts[:task].to_s
            # 4.1 — allow success: 'soft' (HER) distinct from true/false
            raw_ok  = opts[:success]
            success = if ['soft', :soft].include?(raw_ok)
                        'soft'
                      else
                        raw_ok ? true : false
                      end
            raise 'ERROR: task is required' if task.strip.empty?

            tags = Array(opts[:tags]).map(&:to_s)
            details = opts[:details].to_s[0, OUTCOME_DETAILS_MAX]
            decision = if opts[:outcome].is_a?(Hash)
                         Reward.resolve_outcome(outcome: opts[:outcome])
                       elsif opts.key?(:score) && success != 'soft'
                         Reward.resolve_outcome(outcome: { score: opts[:score], source: opts[:judge_source] || :manual, confidence: opts[:confidence] })
                       end
            if decision || opts.key?(:score)
              score = decision ? decision[:score] : opts[:score].to_f
              want = (decision ? decision[:verdict] : verdict_for_score(score: score)).to_s
              tags = (tags - %w[solved partial wrong unknown]) << want
              details = details.sub(
                /\A(solved|partial|wrong|unknown)\(\d+(?:\.\d+)?\)/i,
                "#{want}(#{score.nil? ? 'unknown' : format('%.2f', score)})"
              )
              success = decision[:success] if decision
            end

            entry = {
              id: Digest::SHA256.hexdigest("#{task}-#{Time.now.to_f}")[0, 12],
              task: task,
              success: success,
              details: details,
              session_id: opts[:session_id],
              tags: tags,
              timestamp: Time.now.utc.iso8601
            }
            entry[:score] = score if decision || opts.key?(:score)
            entry[:evidence_ref] = evidence_ref if evidence_ref
            if decision
              %i[verdict confidence training_score decision_version verification verifier_verdict grounded critic_pass judge_score quality_score rationale claimed_completion verified_completion false_completion].each do |key|
                entry[key] = decision[key] if decision.key?(key)
              end
              entry[:status] = 'unverified' if decision[:training_score].nil?
            end
            src = opts[:judge_source].to_s
            src = decision[:source].to_s if decision && decision[:source]
            entry[:judge_source] = src unless src.empty?
            vv = (decision ? decision[:verifier_verdict] : opts[:verifier_verdict] || opts['verifier_verdict']).to_s
            entry[:verifier_verdict] = vv unless vv.empty?
            vc = (opts[:verdict_class] || opts['verdict_class']).to_s
            entry[:verdict_class] = vc unless vc.empty?
            entry[:remediation_hint] = opts[:remediation_hint].to_s unless opts[:remediation_hint].to_s.empty?
            entry[:status] = 'conflicted' if opts[:verifier_verdict].to_s == 'pass' && !entry[:verification] && opts[:score].to_f < 0.6
            check = consistency_check(details: details, success: success, rationale: opts[:rationale])
            if check == :disputed
              entry[:status] = 'disputed'
              disputed_save(entry: entry)
              return entry
            end
            FileUtils.mkdir_p(File.dirname(LEARNING_FILE))
            File.open(LEARNING_FILE, 'a') { |f| f.puts(JSON.generate(entry)) }
            maybe_prune_outcomes!

            # M4 — default: outcomes live in learning.jsonl ONLY.
            # M4.1 — PROCESS SOPs (rubocop/rake/spec after code changes, etc.)
            # are promoted into PWN::AI::Memory[:lesson] so PromptBuilder recall
            # survives across sessions. Without this, the agent re-learns
            # "run rubocop after every patch" every turn (empty memory.json).
            promote_process_lesson(entry: entry) if defined?(PWN::AI::Memory) && !%w[conflicted unverified].include?(entry[:status].to_s)
            if opts.key?(:score) && (!decision || !decision[:training_score].nil?) && defined?(Curriculum) && Curriculum.respond_to?(:calibrate)
              pred = opts[:predicted]
              pred = Thread.current[:pwn_plan_predicted] if pred.nil?
              pred = opts[:confidence] if pred.nil?
              eng = opts[:engine]
              eng = (PWN::Config::Env.dig(:ai, :active) if defined?(PWN::Config::Env)) if eng.to_s.empty?
              Curriculum.calibrate(predicted: pred, actual: decision ? decision[:training_score] : opts[:score], engine: eng)
            end
            entry
          ensure
            PWN::AI::Sessions.deactivate(lease: lease)
            learning_unlock(lock: lock) if lock
          end

          public_class_method def self.consistency_check(opts = {})
            outcome = opts[:outcome]
            return :ok unless outcome.is_a?(Hash)
            return :disputed if Reward.resolve_outcome(outcome: outcome)[:success] != opts[:success]

            :ok
          end

          public_class_method def self.disputed_save(opts = {})
            lock = learning_lock
            entry = opts[:entry] || {}
            lease, evidence_ref = source_ownership(session_id: entry[:session_id])
            entry = entry.merge(evidence_ref: evidence_ref) if evidence_ref
            FileUtils.mkdir_p(File.dirname(DISPUTED_FILE))
            File.open(DISPUTED_FILE, 'a') { |f| f.puts(JSON.generate(entry)) }
            entry
          ensure
            PWN::AI::Sessions.deactivate(lease: lease)
            learning_unlock(lock: lock) if lock
          end

          # Manual noncanonical IDs are legacy provenance, not canonical evidence
          # claims. Existing legacy transcripts still get lifetime ownership.
          # Called only under learning_lock, so deletion cannot race this decision.
          private_class_method def self.source_ownership(opts = {})
            sid = opts[:session_id].to_s
            safe = !sid.empty? && File.basename(sid) == sid && !sid.include?("\0") && !%w[. ..].include?(sid)
            path = File.join(PWN::AI::Sessions::SESSIONS_DIR, "#{sid}.jsonl") if safe
            return [PWN::AI::Sessions.activate(session_id: sid), nil] if path && (File.exist?(path) || File.symlink?(path))
            return [nil, nil] unless sid.match?(PWN::AI::Sessions::SESSION_ID)

            raise IOError, 'Missing learning source or verified archived evidence' unless session_evidence(session_id: sid)

            rows = evidence_read(path: LEARNING_FILE).lines.map { |line| JSON.parse(line, symbolize_names: true) }
            row = rows.find { |item| item[:session_id] == sid && item[:evidence_ref] }
            [nil, row.fetch(:evidence_ref)]
          end

          # Supported Method Parameters::
          # rows = PWN::AI::Agent::Learning::Learning.outcomes(
          #   limit: 'optional - max entries returned newest-first (default 50)',
          #   success: 'optional - filter by Boolean outcome',
          #   tag: 'optional - filter by tag substring'
          # )

          public_class_method def self.outcomes(opts = {})
            limit   = opts[:limit] || 50
            want_ok = opts.key?(:success) ? !opts[:success].nil? && opts[:success] != false : nil
            tag     = opts[:tag].to_s.downcase
            return [] unless File.exist?(LEARNING_FILE)

            rows = File.readlines(LEARNING_FILE).map do |l|
              JSON.parse(l, symbolize_names: true)
            rescue StandardError
              nil
            end
            rows.compact!
            rows.reject! { |r| r[:decision_version] && r[:training_score].nil? } unless want_ok.nil?
            rows.select! { |r| want_ok == true ? r[:success] == true : r[:success] == want_ok } unless want_ok.nil?
            rows.select! { |r| Array(r[:tags]).any? { |t| t.to_s.downcase.include?(tag) } } unless tag.empty?
            rows.reverse.first(limit)
          end

          # Supported Method Parameters::
          # stats = PWN::AI::Agent::Learning::Learning.stats

          # Export an operator-authored, inert file-check recipe from a real failure.
          # Never mine executable commands or gold answers from model prose.
          public_class_method def self.regression_task(opts = {})
            row = outcomes(limit: 10_000).find { |entry| entry[:id] == opts[:outcome_id] }
            verification = row && row[:verification]
            raise ArgumentError, 'persisted verified failure required' unless verification.is_a?(Hash) && Reward.resolve_outcome(outcome: row)[:verifier_verdict] == :fail

            request = opts[:request].to_s
            raise ArgumentError, 'original request digest mismatch' if request.empty? || verification[:request_digest] != Digest::SHA256.hexdigest(request)

            requirements = Array(verification[:requirements])
            checks = opts[:checks]
            raise ArgumentError, 'exact original requirement coverage required' unless checks.is_a?(Array) && !requirements.empty? && checks.all?(Hash) && checks.map { |check| check[:requirement] }.uniq.sort == requirements.sort
            raise ArgumentError, 'original requirement spans required' unless requirements.all? { |requirement| request.include?(requirement) }

            checks.each do |check|
              path = check[:path].to_s
              raise ArgumentError, 'only relative in-root artifact paths allowed' if path.empty? || path.start_with?('/') || path.split('/').include?('..') || path.include?("\0")
              raise ArgumentError, 'authored file/json expected content required' unless %w[file json].include?(check[:kind].to_s) && check.key?(:expected)
            end
            contract = { request: request, requirements: requirements, checks: checks.map { |check| check.slice(:requirement, :kind, :path, :expected) } }
            # Detach returned recipes from caller and ledger objects; JSON is the
            # portable fixture format used by the existing RSpec harness.
            contract = JSON.parse(JSON.generate(contract), symbolize_names: true)
            { schema: 'pwn-failure-regression-v1', split: 'regression', source_outcome_id: row[:id],
              source_verification_sha256: Digest::SHA256.hexdigest(JSON.generate(verification)),
              contract_sha256: Digest::SHA256.hexdigest(JSON.generate(contract)), contract: contract }
          end

          public_class_method def self.stats(opts = {})
            rows   = outcomes(limit: 10_000)
            total  = rows.length
            claims = rows.count { |row| row[:claimed_completion] == true }
            false_completions = rows.count { |row| row[:false_completion] == true }
            verified_completions = rows.count { |row| row[:verified_completion] == true }
            checked_claims = rows.count { |row| row[:claimed_completion] == true && !row[:verified_completion].nil? }
            rows = rows.reject { |r| (r[:decision_version] && r[:training_score].nil?) || r[:success].nil? }
            evaluated = rows.length
            ok     = rows.count { |r| r[:success] == true }
            skills = defined?(PWN::AI::Skills) && PWN::AI::Skills.is_a?(Hash) ? PWN::AI::Skills.keys.length : 0
            mem    = defined?(PWN::AI::Memory) ? PWN::AI::Memory.load.keys.length : 0
            raw    = evaluated.positive? ? (ok.to_f / evaluated).round(3) : 0.0
            jmean  = evaluated.positive? ? weighted_judge_mean(rows: rows) : nil
            distrust = 0.0
            distrust = Reward.proxy_distrust.to_f.clamp(0.0, 1.0) if defined?(Reward) && Reward.respond_to?(:proxy_distrust)
            orm = rows.select { |r| r[:judge_source].to_s != 'heuristic' && r[:source].to_s != 'heuristic' }
            heur = rows.select { |r| r[:judge_source].to_s == 'heuristic' || r[:source].to_s == 'heuristic' }
            orm_n = orm.length
            heur_n = heur.length
            orm_ok = orm.count { |r| r[:success] == true }
            heur_ok = heur.count { |r| r[:success] == true }
            {
              total_outcomes: total,
              submissions: (Submission.optional { Submission.stats } if opts.fetch(:include_submissions, true)),
              completion_claims: claims,
              checked_completion_claims: checked_claims,
              false_completions: false_completions,
              verified_completions: verified_completions,
              false_completion_rate: checked_claims.positive? ? false_completions.to_f / checked_claims : nil,
              unknown_outcomes: total - evaluated,
              successes: ok,
              failures: rows.count { |r| r[:success] == false },
              success_rate: raw,
              success_rate_orm: orm_n.positive? ? (orm_ok.to_f / orm_n).round(3) : 0.0,
              success_rate_heur: heur_n.positive? ? (heur_ok.to_f / heur_n).round(3) : 0.0,
              orm_n: orm_n,
              heur_n: heur_n,
              adjusted_success_rate: discount_success_rate(proxy: raw, judge: jmean, distrust: distrust),
              proxy_distrust: distrust,
              skills_known: skills,
              memory_entries: mem,
              judge_mean: jmean,
              reward_sentinel: (Reward.sentinel if defined?(Reward)),
              calibration: (Metrics.calibration if defined?(Metrics) && Metrics.respond_to?(:calibration)),
              preference_pairs: (Reward.preferences(limit: 100_000).length if defined?(Reward)),
              tool_metrics: (Metrics.summary(limit: 5) if defined?(Metrics)),
              extrospection: (Extrospection.stats if defined?(Extrospection))
            }
          end

          # Supported Method Parameters::
          # ctx = PWN::AI::Agent::Learning::Learning.to_context(
          #   limit: 'optional - number of recent outcomes to surface (default 5)',
          #   request: 'optional - original operator request; outcomes sharing its vocabulary are listed before unrelated recent ones'
          # )

          public_class_method def self.to_context(opts = {})
            limit = opts[:limit] || 5
            # Fetch a wider window so prefer_primary_tasks can drop critic/red_team
            # envelope rows (REQUEST:/GOAL: prefixes) without starving the block.
            rows  = relevant_first(rows: prefer_primary_tasks(rows: outcomes(limit: limit * 4)), request: opts[:request]).first(limit)
            fails = relevant_first(rows: prefer_primary_tasks(rows: outcomes(limit: 200, success: false)), request: opts[:request])
            fails = fails.reject { |r| r[:status].to_s == 'conflicted' }
            fails = fails.reject { |r| r[:verifier_verdict].to_s == 'pass' }
            fails = fails.reject { |r| r[:details].to_s.match?(/\bPASS\b/) && r[:success] == true }
            fails = fails.select do |r|
              v = r[:verdict].to_s
              v == 'wrong' || v == 'refused' || (r[:score].to_f < 0.3 && !r[:details].to_s.match?(/\bPASS\b/)) || r[:success] == false
            end
            fails = fails.reject { |r| r[:success] == true }
            # Do not mirror the same ids under both headings — that doubled the
            # failure signal and made RECENT OUTCOMES == RECENT FAILURES when the
            # last N attempts all failed (the injected block looked "stuck").
            row_ids = rows.map { |r| r[:id] }.compact
            fails = fails.reject { |r| row_ids.include?(r[:id]) }.first(limit)
            return '' if rows.empty? && fails.empty?

            fmt = lambda do |r|
              unknown = r[:status].to_s == 'unverified' || (r[:decision_version] && r[:training_score].nil?)
              flag = case r[:success]
                     when true then '✓'
                     when 'soft', :soft then '∼'
                     else '✗'
                     end
              score = r.key?(:score) ? format('%.2f', r[:score].to_f) : '-'
              if unknown
                flag = '?'
                score = 'unknown'
              end
              task  = display_task(task: r[:task])
              line  = "  #{flag} [#{score}] #{task} (#{r[:timestamp]})"
              # Surface a one-line cause crumb so the agent can actually learn
              # from failures instead of only seeing that they failed.
              if r[:success] != true && !unknown
                if r[:verdict_class].to_s == ''
                  crumb = cause_crumb(details: r[:details])
                  line += "\n      cause: #{crumb}" unless crumb.empty?
                else
                  line += "\n      cause: #{r[:verdict_class]} #{r[:remediation_hint]}"
                end
              end
              line
            end
            s   = stats(include_submissions: false)
            jm  = s[:judge_mean]
            d   = s[:proxy_distrust].to_f
            rate = d > 0.05 ? s[:adjusted_success_rate] : s[:success_rate]
            tag  = d > 0.05 ? ' adj' : ''
            hdr = "RECENT OUTCOMES (success_rate=#{(rate.to_f * 100).round(1)}%#{tag} success=orm:#{(s[:success_rate_orm].to_f * 100).round(1)}%(#{s[:orm_n]}) / heur:#{(s[:success_rate_heur].to_f * 100).round(1)}%(#{s[:heur_n]})#{" judge_mean=#{jm}" if jm} over #{s[:total_outcomes]} attempts)"
            out = "#{hdr}\n#{rows.map(&fmt).join("\n")}\n"
            out += "RECENT FAILURES (learn from these — do not repeat)\n#{fails.map(&fmt).join("\n")}\n" unless fails.empty?
            "#{out}\n"
          end

          # Supported Method Parameters::
          # msgs = PWN::AI::Agent::Learning::Learning.exemplars_for(
          #   request: 'required - current user request',
          #   limit: 'optional - max exemplar traces to return (default 1)',
          #   max_msgs: 'optional - cap on messages per exemplar (default 6)'
          # )
          #
          # Retrieval-augmented BEHAVIOUR: keyword-matches request against
          # prior successful outcomes in learning.jsonl, loads the matching
          # session, and compresses its (user, tool, assistant) trace into a
          # short few-shot exemplar Loop.run splices between system and user.
          # Local models are dramatically better with 1 concrete example than
          # with 25 abstract lessons.

          public_class_method def self.exemplars_for(opts = {})
            request  = opts[:request].to_s.downcase
            limit    = (opts[:limit]    || 1).to_i
            max_msgs = (opts[:max_msgs] || 6).to_i
            return [] if request.strip.empty?

            tokens = request.scan(/[a-z0-9_]{3,}/).uniq
            return [] if tokens.empty?

            now = Time.now.utc
            # C2 — prioritized replay: priority = judge_score × recency_decay × keyword_sim
            # C2 — strict success:true only (excludes HER success:'soft'). Also
            # down-weight any residual hindsight-tagged rows so partial failures
            # never launder into full-strength few-shot exemplars.
            # P20 — strict success:true AND prefer high judge scores. Drop rows
            # with explicit low ORM score so proxy-true / judge-low cannot be few-shot.
            pool = outcomes(limit: 500, success: true).reject { |r| r[:session_id].to_s.empty? }
            pool = pool.reject { |r| r.key?(:score) && r[:score].to_f < 0.6 }
            scored = pool.map do |r|
              sim   = tokens.count { |t| r[:task].to_s.downcase.include?(t) }.to_f / tokens.length
              age_d = (now - Time.parse(r[:timestamp].to_s)) / 86_400.0
              decay = Math.exp(-age_d / 30.0)
              score = (r[:score] || 1.0).to_f
              tags  = Array(r[:tags]).map(&:to_s)
              # HER / soft / hindsight → 0.35× so they cannot dominate C2 priority
              score *= 0.35 if r[:success].to_s == 'soft' || tags.intersect?(%w[hindsight her soft])
              [r, sim * decay * score]
            rescue StandardError
              [r, 0.0]
            end
            hits = scored.reject { |_, pr| pr <= 0.0 }.sort_by { |_, pr| -pr }.first(limit).map(&:first)

            hits.flat_map { |r| compress_exemplar(session_id: r[:session_id], max_msgs: max_msgs) }
          rescue StandardError
            []
          end

          # Supported Method Parameters::
          # info = PWN::AI::Agent::Learning::Learning.export_finetune(
          #   format: 'optional - :sharegpt (default) | :openai_jsonl',
          #   out: 'optional - output path (default ~/.pwn/finetune/pwn-YYYYMMDD.jsonl)',
          #   min_tools: 'optional - only sessions with >= N tool messages (default 1)'
          # )
          #
          # Turns the learning corpus into a supervised dataset: every session
          # whose learning.jsonl outcome is success:true becomes one training
          # sample (system, user, assistant/tool_calls, tool, ..., final). Pair
          # with a weekly PWN::AI::Cron job that runs `ollama create <tag>-pwn -f
          # Modelfile` over the export - the only path to ACTUAL parity with a
          # frontier model, because it changes the weights not just the scaffold.

          # P12 — SFT quality gate (as hard as DPO source-cap): drop HER/soft,
          # low judge_score, auto-only noise without score, and PRM-compress
          # trajectories so LoRA is not 5MB of "how we flailed".
          SFT_MIN_SCORE = 0.6
          SFT_MAX_TOOL_CHARS = 1_200

          public_class_method def self.export_finetune(opts = {})
            fmt       = (opts[:format] || :sharegpt).to_sym
            min_tools = (opts[:min_tools] || 1).to_i
            min_score = (opts[:min_score] || SFT_MIN_SCORE).to_f
            compress  = opts.key?(:compress) ? opts[:compress] : true
            FileUtils.mkdir_p(FINETUNE_DIR)
            out = opts[:out] || File.join(FINETUNE_DIR, "pwn-#{Time.now.utc.strftime('%Y%m%d')}.jsonl")

            # 4.1 / P12 — exclude HER soft-success + low-score + untagged auto flail
            gold = outcomes(limit: 10_000, success: true).reject do |r|
              tags = Array(r[:tags]).map(&:to_s)
              soft = r[:success].to_s == 'soft' || tags.intersect?(%w[hindsight her soft])
              low  = !r[:score].nil? && r[:score].to_f < min_score
              # require a score when present in corpus era that has scores
              soft || low
            end
            # prefer highest-score outcome per session
            by_sid = {}
            gold.each do |r|
              sid = r[:session_id].to_s
              next if sid.empty?

              prev = by_sid[sid]
              by_sid[sid] = r if prev.nil? || r[:score].to_f >= prev[:score].to_f
            end
            sids = by_sid.keys
            rows = 0
            dropped = { tools: 0, empty: 0, load: 0 }
            File.open(out, 'w') do |f|
              sids.each do |sid|
                t = begin
                  PWN::AI::Sessions.load(session_id: sid)
                rescue StandardError
                  dropped[:load] += 1
                  next
                end
                tool_n = t.count { |e| e[:role].to_s == 'tool' }
                if tool_n < min_tools
                  dropped[:tools] += 1
                  next
                end

                conv = if compress
                         compress_finetune_trace(transcript: t, max_tool_chars: SFT_MAX_TOOL_CHARS)
                       else
                         t.map { |e| { role: e[:role].to_s, content: e[:content].to_s } }
                          .reject { |e| e[:role] == 'system' && e[:content].start_with?('Session started') }
                       end
                if conv.nil? || conv.empty? || conv.none? { |m| m[:role].to_s == 'assistant' }
                  dropped[:empty] += 1
                  next
                end

                line = case fmt
                       when :openai_jsonl then { messages: conv }
                       else { conversations: conv.map { |m| { from: sharegpt_role(role: m[:role]), value: m[:content] } } }
                       end
                f.puts(JSON.generate(line))
                rows += 1
              end
            end
            {
              path: out, format: fmt, sessions: sids.length, samples: rows,
              bytes: File.size(out), min_score: min_score, compressed: compress,
              dropped: dropped
            }
          end

          # Supported Method Parameters::
          # skill = PWN::AI::Agent::Learning::Learning.distill_skill(
          #   name: 'required - snake_case name for the new skill',
          #   session_id: 'optional - PWN::AI::Sessions id to mine (uses its transcript)',
          #   content: 'optional - explicit markdown body; overrides transcript mining',
          #   references: 'optional - Array of reference URLs / CWE / CVE / ATT&CK ids'
          # )

          public_class_method def self.distill_skill(opts = {})
            raise 'ERROR: name is required' if opts[:name].to_s.strip.empty?

            body = opts[:content].to_s
            body = build_skill_from_session(session_id: opts[:session_id], name: opts[:name]) if body.strip.empty? && opts[:session_id]
            raise 'ERROR: content or session_id is required' if body.strip.empty?

            root = skills_dir
            out  = PWN::Config::Mgmt.write_skill(
              name: opts[:name],
              description: opts[:description],
              content: body,
              references: opts[:references],
              pwn_skills_path: root
            )
            PWN::Config::Mgmt.load_skills(pwn_skills_path: root) if PWN::Config::Mgmt.respond_to?(:load_skills)
            note_outcome(task: "distill_skill:#{out[:name]}", success: true, details: "Saved #{out[:path]}", tags: %w[skill auto])
            out.merge(saved: true)
          end

          # Fold RL artefacts (mistakes / structured_fix / an explicit lesson)
          # into an existing skill. Does not create skills (use distill_skill /
          # skill_create). Does not write loop-law. Dedupes by mistake signature.
          public_class_method def self.update_skill(opts = {})
            dry = opts[:dry_run] ? true : false
            lesson = opts[:lesson].to_s.strip
            notes = rl_skill_notes(
              signature: opts[:signature],
              request: opts[:request] || opts[:query],
              lesson: lesson
            )
            return { updated: false, reason: 'no rl notes' } if notes.empty?

            target = locate_skill_for_update(
              name: opts[:name],
              query: opts[:query] || opts[:request] || notes.map { |n| n[:text] }.join(' ')
            )
            return { updated: false, reason: 'no matching skill', notes: notes } unless target

            body = skill_body_without_frontmatter(meta: target[:meta])
            added = []
            notes.each do |note|
              next if body.include?(note[:id])

              added << note
            end
            return { updated: false, name: target[:name], reason: 'already folded', notes: notes } if added.empty?

            block = added.map { |n| "- [#{n[:id]}] #{n[:text]}" }.join("\n")
            body = if body.match?(/^\#{1,3}\s*RL feedback\s*$/i)
                     "#{body.rstrip}\n#{block}\n"
                   else
                     "#{body.rstrip}\n\n## RL feedback\n#{block}\n"
                   end
            return { updated: false, dry_run: true, name: target[:name], added: added.map { |n| n[:text] } } if dry

            root = skills_dir
            out = PWN::Config::Mgmt.write_skill(
              name: target[:name],
              description: target[:meta][:description],
              content: body,
              references: target[:meta][:references],
              license: (target[:meta][:frontmatter] || {})['license'],
              allowed_tools: target[:meta][:allowed_tools],
              metadata: (target[:meta][:frontmatter] || {})['metadata'],
              pwn_skills_path: root
            )
            PWN::Config::Mgmt.load_skills(pwn_skills_path: root) if PWN::Config::Mgmt.respond_to?(:load_skills)
            note_outcome(
              task: "skills_update:#{target[:name]}",
              success: true,
              details: "Folded #{added.length} RL note(s)",
              tags: %w[skill rl]
            )
            out.merge(updated: true, added: added.map { |n| n[:id] })
          rescue StandardError => e
            { updated: false, error: "#{e.class}: #{e.message}" }
          end

          # Supported Method Parameters::
          # report = PWN::AI::Agent::Learning::Learning.reflect(
          #   session_id: 'required - PWN::AI::Sessions id to analyse',
          #   dry_run: 'optional - when true, do not write to Memory/Skills (default false)'
          # )
          #
          # Uses PWN::AI::Agent::Learning::Reflect (when available) to LLM-summarise the
          # session into structured lessons. Falls back to a heuristic
          # extractor when module_reflection is disabled so learning never stops.

          public_class_method def self.reflect(opts = {})
            session_id = opts[:session_id]
            dry_run    = opts[:dry_run] ? true : false
            raise 'ERROR: session_id is required' if session_id.to_s.empty?

            transcript = PWN::AI::Sessions.load(session_id: session_id)
            return { session_id: session_id, lessons: [], reason: 'empty transcript' } if transcript.empty?

            lessons = introspective_lessons(transcript: transcript)
            source, conf = lessons.empty? ? [:heuristic, 0.3] : [:reflect, 0.8]
            lessons = heuristic_lessons(transcript: transcript) if lessons.empty?

            saved = []
            lessons.each do |l|
              next if l.to_s.strip.empty?

              key = :"reflect_#{session_id}_#{Digest::SHA256.hexdigest(l)[0, 8]}"
              # M3 — provenance + confidence + ttl so consolidate evicts
              # low-confidence heuristic lessons before hand-written ones.
              PWN::AI::Memory.remember(key: key, value: l, category: :lesson, source: source, confidence: conf, importance: conf, ttl: source == :heuristic ? 7 * 86_400 : nil) unless dry_run
              saved << { key: key, lesson: l }
            end
            consolidate unless dry_run

            { session_id: session_id, lessons: saved, count: saved.length, dry_run: dry_run }
          end

          # Supported Method Parameters::
          # tick = PWN::AI::Agent::Learning::Learning.rsi_tick(
          #   request: 'optional - operator request that triggered this measurement',
          #   request_class: 'optional - Metrics.request_class label (default: the current mission class)'
          # )
          #
          # Recursive self-improvement check run after every introspected
          # mission: the exploit success rate against its last snapshot, then
          # the mission efficiency trend of requests like this one.

          public_class_method def self.rsi_tick(opts = {})
            request = opts[:request].to_s
            return { skipped: true, request: request, regressed: false } unless defined?(Metrics)

            current_esr = Metrics.esr
            current_asr = Metrics.asr
            prev = Metrics.previous_rates
            regressed = !current_esr[:rate].nil? && !prev[:esr].nil? && current_esr[:rate] < prev[:esr].to_f
            if regressed
              note_outcome(
                task: 'RSI exploit rate regressed',
                success: false,
                details: "esr #{prev[:esr]} -> #{current_esr[:rate]} asr=#{current_asr[:rate]} #{request}"[0, 400],
                tags: %w[rsi esr]
              )
            end
            Metrics.snapshot_rates(esr: current_esr[:rate], asr: current_asr[:rate])
            efficiency = mission_efficiency_tick(request: request, request_class: opts[:request_class])
            skills = skill_review_tick(request: request, request_class: opts[:request_class])
            { esr: current_esr, asr: current_asr, regressed: regressed, efficiency: efficiency, skills: skills, request: request }
          rescue StandardError
            { skipped: true, regressed: false, request: request }
          end

          # The third RSI signal: a skill that keeps riding along on failed
          # missions of this class while the class completes more often without
          # it. One failed outcome per skill and window points skills_update /
          # skill_view at the procedure to fix; the next mission loads the
          # revised text.
          private_class_method def self.skill_review_tick(opts = {})
            return [] unless defined?(SkillLoader) && SkillLoader.respond_to?(:review_candidates)

            klass = opts[:request_class] || Metrics.current_mission_class
            klass = Metrics.request_class(request: opts[:request]) if klass.to_s.empty? && !opts[:request].to_s.empty?
            return [] if klass.to_s.empty?

            rows = SkillLoader.review_candidates(request_class: klass)
            rows.each do |row|
              next if skill_review_noted?(name: row[:name], klass: klass, n: row[:n])

              note_outcome(
                task: "RSI skill review #{row[:name]}",
                success: false,
                details: "skill=#{row[:name]} class=#{klass} completed #{row[:ok]}/#{row[:n]} missions it was loaded for (class rate #{row[:baseline]}); review the procedure with skill_view and fold the fix in with skills_update"[0, 400],
                tags: %w[rsi skill] + [row[:name]]
              )
            end
            rows
          rescue StandardError
            []
          end

          private_class_method def self.skill_review_noted?(opts = {})
            marker = "skill=#{opts[:name]} class=#{opts[:klass]} completed"
            outcomes(limit: 200).any? do |row|
              row[:task].to_s == "RSI skill review #{opts[:name]}" && row[:details].to_s.include?(marker) && row[:details].to_s.match?(%r{/#{opts[:n]} missions})
            end
          rescue StandardError
            false
          end

          # The second RSI signal: speed, cost and host-verified completion of
          # requests like this one, read from the mission ledger. A regression
          # becomes one failed outcome per window, visible under RECENT FAILURES
          # and in Learning.stats; ESR regression handling above is unchanged.
          private_class_method def self.mission_efficiency_tick(opts = {})
            return nil unless Metrics.respond_to?(:mission_trend)

            klass = opts[:request_class] || Metrics.current_mission_class
            klass = Metrics.request_class(request: opts[:request]) if klass.to_s.empty? && !opts[:request].to_s.empty?
            return nil if klass.to_s.empty?

            trend = Metrics.mission_trend(request_class: klass)
            if trend[:regressed] && !efficiency_noted?(klass: klass, since: trend[:recent_since])
              dims = trend[:regressions].map(&:to_s)
              brief = lambda do |window|
                "hops=#{window[:hops]} tools=#{window[:tool_calls]} s=#{window[:elapsed].to_f.round(1)} done=#{window[:completion_rate]}"
              end
              note_outcome(
                task: 'RSI mission efficiency regressed',
                success: false,
                details: "class=#{klass} regressed=#{dims.join(',')} recent[#{brief.call(trend[:recent])}] prior[#{brief.call(trend[:prior])}] #{opts[:request]}"[0, 400],
                tags: %w[rsi efficiency] + dims
              )
            end
            trend
          rescue StandardError
            nil
          end

          # One note per comparison window: a class that stays regressed is not
          # re-reported on every mission until its newest window moves on.
          private_class_method def self.efficiency_noted?(opts = {})
            marker = "class=#{opts[:klass]} "
            since = opts[:since].to_s
            outcomes(limit: 100).any? do |row|
              row[:task].to_s == 'RSI mission efficiency regressed' && row[:details].to_s.include?(marker) &&
                (since.empty? || row[:timestamp].to_s >= since)
            end
          end

          # Supported Method Parameters::
          # PWN::AI::Agent::Learning::Learning.auto_introspect(
          #   session_id: 'required - id of the just-completed session',
          #   request: 'optional - original user request (for outcome logging)',
          #   final: 'optional - final assistant answer (for outcome logging)'
          # )
          #
          # Called by Loop.run when PWN::Config::Env[:ai][:agent][:auto_introspect] is
          # truthy. Never raises — learning must not break the primary loop.

          public_class_method def self.auto_introspect(opts = {})
            session_id = opts[:session_id]
            return unless session_id
            return unless auto_introspect_enabled?

            # Post-reply split: Loop.run is on the stack → defer critic/judge/PRM/HER
            # onto a daemon thread so the user already has the reply. Specs,
            # cron, and tools pass through (inline:true or no user-path depth).
            return TurnFinalizer.defer(opts.merge(inline: true)) if defined?(TurnFinalizer) && !opts[:inline] && TurnFinalizer.should_defer?

            t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
            stages_run = []
            stages_skipped = []
            budget_hot = begin
              defined?(Loop) && Loop.respond_to?(:budget_exhaustion_hot?, true) &&
                Loop.send(:budget_exhaustion_hot?)
            rescue StandardError
              false
            end

            elapsed_ms = lambda do
              ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000).round
            end
            # soft = skip expensive; hard = stop almost everything
            over_soft = lambda do
              ms = elapsed_ms.call
              ms >= INTROSPECT_SOFT_MS || budget_hot
            end
            over_hard = lambda do
              ms = elapsed_ms.call
              ms >= INTROSPECT_HARD_MS
            end

            proxy_ok = infer_success(session_id: session_id, final: opts[:final])

            crit = { verdict: :pass, source: :skipped }
            # Live-turn critic is always text-only. A tool-armed persona is
            # another Loop.run of the same goal (opens more browsers, never
            # returns the operator answer). Cron/practice still call
            # Curriculum.critic without text_only.
            if !defined?(Curriculum) || over_hard.call
              stages_skipped << :critic
            else
              stages_run << :critic_text_only
              crit = Curriculum.critic(
                request: opts[:request],
                final: opts[:final],
                session_id: session_id,
                text_only: true
              )
            end

            # R1 judge — always attempt (heuristic is cheap; LLM gated inside)
            stages_run << :judge
            critic_pass = crit[:verdict] == :flaw ? false : nil
            v = Reward.judge(request: opts[:request], final: opts[:final], session_id: session_id, proxy_ok: proxy_ok, predicted: opts[:predicted], critic_pass: critic_pass) if defined?(Reward)
            v ||= { score: nil, source: :error, verdict: :unknown, success: nil }
            v = Reward.resolve_outcome(outcome: v, critic_pass: critic_pass)
            ok = v[:success]

            # W1 pending user_correction pair
            pend = Thread.current[:pwn_pending_pref]
            if pend && ok && defined?(Reward)
              stages_run << :user_correction_pref
              Reward.record_preference(
                prompt: pend[:prompt],
                rejected: pend[:rejected],
                chosen: opts[:final].to_s,
                source: :user_correction,
                shape: :revised_answer,
                force: true
              )
              Thread.current[:pwn_pending_pref] = nil
            end

            # Soft plan-quality feature (W3) — tag only; not full DPO.
            plan_cov = nil
            if defined?(Reward) && Reward.respond_to?(:plan_coverage)
              begin
                plan_for_cov = opts[:plan]
                unless plan_for_cov.nil?
                  plan_cov = Reward.plan_coverage(
                    plan: plan_for_cov || [],
                    final: opts[:final],
                    request: opts[:request],
                    session_id: session_id
                  )
                  stages_run << :plan_coverage if plan_cov && plan_cov[:total].to_i.positive?
                end
              rescue StandardError => e
                warn "[pwn-ai/learning] plan_coverage swallowed: #{e.class}: #{e.message}"
              end
            end

            stages_run << :note_outcome
            outcome_tags = ['auto', 'loop', v[:verdict].to_s]
            outcome_tags << plan_cov[:tag] if plan_cov && plan_cov[:tag]
            outcome_tags << "plan_cover=#{plan_cov[:score]}" if plan_cov && plan_cov[:total].to_i.positive?
            # P29 — persist the bare user ask (strip REQUEST:/GOAL: envelopes at write time)
            task_txt = display_task(task: opts[:request].to_s)
            task_txt = opts[:request].to_s[0, 100] if task_txt.empty?
            note_outcome(
              task: task_txt,
              success: ok,
              score: v[:score],
              outcome: v,
              details: "#{v[:verdict]}(#{v[:score].to_f.round(2)}) #{v[:rationale]} | #{opts[:final].to_s[0, 200]}",
              session_id: session_id,
              tags: outcome_tags,
              judge_source: v[:source]
            )

            unless v[:training_score].nil?
              stages_run << :fold_judge
              fold_judge_into_metrics(session_id: session_id, score: v[:training_score], confidence: v[:confidence])
            end
            # R5 — close the live MDP episode with the ORM terminal reward.
            if defined?(PWN::AI::Agent::Policy) && Policy.respond_to?(:finish)
              stages_run << :policy
              Policy.finish(
                session_id: session_id,
                close_role: Thread.current[TurnFinalizer::INLINE_KEY] ? :deferred : :learning,
                score: v[:training_score],
                attribution: v.dig(:verification, :runner_version) == 1 ? v.dig(:verification, :attribution) : nil,
                confidence: v[:confidence],
                verdict: v[:verdict],
                proxy_ok: ok,
                final: opts[:final],
                ts_state: opts[:ts_state]
              )
            end

            # R2 PRM — skip under hard cap (expensive LLM); keep under soft if heuristic path
            if over_hard.call || !defined?(Reward) || v[:training_score].nil? || !ok
              stages_skipped << :prm
            else
              stages_run << :prm
              Reward.prm(request: opts[:request], session_id: session_id)
            end

            # C3 HER — only on failure; skip hard
            if !ok && !v[:training_score].nil? && defined?(Curriculum) && !over_hard.call
              stages_run << :hindsight
              Curriculum.hindsight(request: opts[:request], final: opts[:final], session_id: session_id)
            else
              stages_skipped << :hindsight unless ok
            end

            # W3 calibrate — cheap; always write so Metrics.calibration is never empty.
            predicted = opts[:predicted]
            predicted = recover_predicted_from_session(session_id: session_id) if predicted.nil?
            stages_run << :calibrate if defined?(Curriculum)

            # reflect on success — skip soft/hard (LLM + memory writes)
            # M4.1 — also reflect when the request/final is a process SOP
            # (code hygiene) even if judge score < 0.6, so rubocop/rake
            # lessons still land in PWN::AI::Memory.
            process_sop = !v[:training_score].nil? && process_sop_text?(text: "#{opts[:request]} #{opts[:final]}")
            if (ok || process_sop) && !over_soft.call
              stages_run << :reflect
              reflect(session_id: session_id)
            elsif ok || process_sop
              stages_skipped << :reflect
              # Cheap path under soft budget: still promote a canned process lesson
              if process_sop && defined?(PWN::AI::Memory)
                promote_process_lesson(
                  entry: {
                    task: opts[:request].to_s[0, 120],
                    success: ok,
                    score: v[:score],
                    details: opts[:final].to_s[0, 500],
                    tags: %w[auto process_sop]
                  }
                )
              end
            end

            # R3 sentinel — cheap disk math; always
            if defined?(Reward)
              stages_run << :sentinel
              Reward.sentinel
            end

            # E ambient extrospect — skip soft (can launch probes)
            if defined?(Extrospection) && !over_soft.call
              stages_run << :extrospect
              Extrospection.auto_extrospect(session_id: session_id)
            else
              stages_skipped << :extrospect
            end

            # Keep ~/.pwn RL stores lean on the feedback path (memory +
            # learning.jsonl + mistakes + sessions). Throttled; never raises.
            # Disk-only work: skip only hard budget / budget_hot.
            begin
              if !over_hard.call && !budget_hot && should_gc_stores?
                stages_run << :lean_gc
                gc_stores!(current_session_id: session_id)
              elsif should_gc_stores?
                stages_skipped << :lean_gc
              end
            rescue StandardError => e
              warn "[pwn-ai/learning] post-introspect lean swallowed: #{e.class}: #{e.message}"
            end

            if defined?(Metrics)
              stages_run << :rsi
              rsi_tick(request: opts[:request])
            end

            skill_review = nil
            if defined?(SkillReview)
              stages_run << :skill_review
              skill_review = SkillReview.review_turn(request: opts[:request], final: opts[:final], success: opts[:success], session_id: opts[:session_id])
            end

            {
              ok: ok,
              score: v[:score],
              elapsed_ms: elapsed_ms.call,
              budget_hot: budget_hot,
              stages_run: stages_run,
              stages_skipped: stages_skipped,
              skill_review: skill_review
            }
          rescue StandardError => e
            warn "[pwn-ai/learning] auto_introspect swallowed: #{e.class}: #{e.message}"
            nil
          end

          public_class_method def self.flip_last_outcome(opts = {})
            lock = learning_lock
            return { flipped: false } unless File.exist?(LEARNING_FILE)

            lines = File.readlines(LEARNING_FILE)
            return { flipped: false } if lines.empty?

            last = JSON.parse(lines.last, symbolize_names: true)
            return { flipped: false } if opts[:session_id] && last[:session_id] && last[:session_id] != opts[:session_id]
            return { flipped: false } unless last[:success]

            last[:success]    = false
            last[:flipped_by] = 'user_correction'
            last[:details]    = "#{last[:details]} | CORRECTED: #{opts[:reason].to_s[0, 200]}".strip
            last[:score]      = 0.0
            lines[-1] = "#{JSON.generate(last)}\n"
            File.write(LEARNING_FILE, lines.join)
            if defined?(Reward) && Reward.respond_to?(:record_preference)
              Reward.record_preference(
                prompt: last[:task].to_s,
                rejected: last[:details].to_s,
                chosen: opts[:reason].to_s,
                source: :user_correction
              )
            end
            { flipped: true, id: last[:id], rejected: last[:details].to_s[0, 2_000] }
          rescue StandardError
            { flipped: false }
          ensure
            learning_unlock(lock: lock) if lock
          end

          # Supported Method Parameters::
          # removed = PWN::AI::Agent::Learning::Learning.consolidate(
          #   max_entries: 'optional - hard cap on PWN::AI::Memory size (default MAX_MEMORY_ENTRIES)'
          # )
          #
          # Deduplicates near-identical lesson values and prunes the oldest
          # entries once the cap is exceeded so the injected MEMORY block
          # stays high-signal.

          public_class_method def self.consolidate(opts = {})
            return PWN::AI::Memory.transaction(path: PWN::AI::Memory::MEMORY_FILE) { consolidate(opts) } unless PWN::AI::Memory.transaction_owned?(path: PWN::AI::Memory::MEMORY_FILE)

            cap = opts[:max_entries] || MAX_MEMORY_ENTRIES
            return { removed: 0 } unless defined?(PWN::AI::Memory)

            mem = nil
            load_err = nil
            begin
              mem = PWN::AI::Memory.load
            rescue StandardError => e
              load_err = e
            end
            if load_err
              warn "[pwn-ai/learning] consolidate aborted (memory load failed): #{load_err.class}: #{load_err.message}"
              return { removed: 0, aborted: true, error: "#{load_err.class}: #{load_err.message}" }
            end
            removed = []

            # M1 — semantic clustering: embed :lesson entries, greedy-merge
            # near-duplicates (cosine ≥ 0.92) via Reflect into ONE imperative
            # lesson. Falls back to sha-dedup when no embed backend.
            removed.concat(semantic_merge(mem: mem)) if defined?(PWN::AI::Memory::Index) && PWN::AI::Memory::Index.available?

            seen = {}
            mem.each do |k, v|
              sig = Digest::SHA256.hexdigest(v[:value].to_s.strip.downcase)[0, 16]
              seen[sig] ? removed << k : seen[sig] = k
            end
            removed.uniq.each { |k| mem.delete(k) }

            # M3 — evict by (age/ttl) / (importance × confidence), NOT
            # oldest-first. Hand-written high-value lessons survive; low-
            # confidence :heuristic auto-gen self-evicts first.
            if mem.size > cap
              now = Time.now.utc
              scored = mem.map do |k, v|
                if defined?(PWN::AI::Memory) && PWN::AI::Memory.respond_to?(:protected_entry?) &&
                   PWN::AI::Memory.protected_entry?(key: k, entry: v)
                  next [k, Float::INFINITY]
                end

                age_d = (now - Time.parse(v[:timestamp].to_s)) / 86_400.0
                ttl_d = (v[:ttl].to_f / 86_400.0)
                imp   = (v[:importance] || 0.5).to_f.clamp(0.05, 1.0)
                conf  = (v[:confidence] || (v[:source].to_s == 'human' ? 0.95 : 0.5)).to_f.clamp(0.05, 1.0)
                staleness = ttl_d.positive? ? age_d / ttl_d : age_d / 90.0
                # lower score = drop first; Infinity protected sorts last
                [k, -(staleness / (imp * conf))]
              rescue StandardError
                [k, 0.0]
              end
              # sort ascending by score so lowest (most stale/low-imp) first
              ordered = scored.sort_by { |_k, s| s }
              drop = []
              ordered.each do |pair|
                k = pair[0]
                break if mem.size - drop.size <= cap
                next if defined?(PWN::AI::Memory) && PWN::AI::Memory.respond_to?(:protected_entry?) &&
                        PWN::AI::Memory.protected_entry?(key: k, entry: mem[k])

                drop << k
              end
              drop.each { |k| mem.delete(k) }
              removed.concat(drop)
            end
            PWN::AI::Memory.save(mem: mem, force: mem.empty?)
            if PWN::AI::Memory.respond_to?(:lean!)
              begin
                PWN::AI::Memory.lean!
              rescue StandardError => e
                warn "[pwn-ai/learning] post-consolidate memory.lean! swallowed: #{e.class}: #{e.message}"
              end
            end
            { removed: removed.uniq.length, remaining: mem.size }
          end

          # Supported Method Parameters::
          # PWN::AI::Agent::Learning::Learning.reset

          public_class_method def self.reset
            lock = learning_lock
            FileUtils.rm_f(LEARNING_FILE)
            { cleared: true }
          ensure
            learning_unlock(lock: lock) if lock
          end

          # -------------------------------------------------------------
          # privates
          # -------------------------------------------------------------

          # P20 — attribute episode judge score to every tool used in session.
          private_class_method def self.fold_judge_into_metrics(opts = {})
            return unless defined?(Metrics) && Metrics.respond_to?(:record_judge)

            sid = opts[:session_id]
            score = opts[:score]
            conf = opts[:confidence]
            src = opts[:source]
            return if sid.to_s.empty? || score.nil?
            return unless defined?(PWN::AI::Sessions)

            names = PWN::AI::Sessions.load(session_id: sid)
                                     .select { |e| e[:role].to_s == 'tool' }
                                     .map { |e| e[:content].to_s[/\A([a-z0-9_]+)\s*→/i, 1] }
                                     .compact
                                     .uniq
            names.each { |n| Metrics.record_judge(name: n, score: score, confidence: conf, source: src) }
          rescue StandardError
            nil
          end

          # P22 — recover plan_first p(success)= from session transcript when
          # the live return floated away (rescue path / degrade).
          private_class_method def self.recover_predicted_from_session(opts = {})
            # Prefer live stash from plan_first in this process.
            stash = Thread.current[:pwn_plan_predicted]
            return stash.to_f.clamp(0.0, 1.0) unless stash.nil?

            sid = opts[:session_id]
            return nil if sid.to_s.empty? || !defined?(PWN::AI::Sessions)

            entries = PWN::AI::Sessions.load(session_id: sid)
            plan = entries.reverse.find do |e|
              e[:role].to_s == 'assistant' && e[:content].to_s.match?(/\bPLAN:\b|p\(success\)\s*=/i)
            end
            return nil unless plan

            plan[:content].to_s[/p\(success\)\s*=\s*([01](?:\.\d+)?)/i, 1]&.to_f
          rescue StandardError
            nil
          end

          # M4.1 — keyword gate for "process / hygiene" SOPs the operator keeps
          # re-requesting (rubocop, rake, rspec, conventions). These must become
          # durable Memory lessons, not just learning.jsonl rows.
          PROCESS_SOP_RX = %r{\b(rubocop|rake\b|rspec|bundle\s+exec|conventions?|lint(?:ing)?|style/|code\s*hygiene|post[- ]?patch|after\s+(?:every\s+)?(?:patch|change|edit))\b}i

          private_class_method def self.process_sop_text?(opts = {})
            opts[:text].to_s.match?(PROCESS_SOP_RX)
          rescue StandardError
            false
          end

          # Promote a short, imperative process lesson into PWN::AI::Memory when the
          # outcome looks like a repeated hygiene SOP. Idempotent per key.
          private_class_method def self.promote_process_lesson(opts = {})
            entry = opts[:entry] || {}
            blob  = "#{entry[:task]} #{entry[:details]} #{Array(entry[:tags]).join(' ')}"
            return nil unless process_sop_text?(text: blob)

            # Only promote successes or near-successes / operator-driven asks
            score = entry[:score]
            okish = entry[:success] == true || entry[:success] == 'soft' ||
                    (score && score.to_f >= 0.5) ||
                    process_sop_text?(text: entry[:task].to_s)
            return nil unless okish

            lesson =
              if blob.match?(/rubocop/i) && blob.match?(/rake|rspec/i)
                'After every code change under /opt/pwn: run `bundle exec rubocop -a` on touched files, then `bundle exec rake` (or targeted rspec). Fix offenses and failures before claiming done. Do not wait for the operator to re-ask.'
              elsif blob.match?(/rubocop/i)
                'After every Ruby edit: run `bundle exec rubocop -a` on the touched paths and clear all offenses before the final answer.'
              elsif blob.match?(/rake|rspec/i)
                'After every code change: run the relevant `bundle exec rspec` / `bundle exec rake` target and leave the suite green before the final answer.'
              else
                'After code changes: run project lint + tests (rubocop, rake/rspec) and fix violations before declaring the task complete.'
              end

            key = :process_sop_code_hygiene
            # Reinforce importance if already present; never duplicate noisy keys
            existing = PWN::AI::Memory.load[key]
            conf = [((existing && existing[:confidence]) || 0.6).to_f + 0.05, 0.99].min
            PWN::AI::Memory.remember(
              key: key,
              value: lesson,
              category: :lesson,
              source: :process_sop,
              confidence: conf,
              importance: 0.95,
              ttl: nil
            )
            { key: key, lesson: lesson, confidence: conf }
          rescue StandardError => e
            warn "[pwn-ai/learning] promote_process_lesson swallowed: #{e.class}: #{e.message}"
            nil
          end

          # Weighted mean of stored outcome scores. LLM ORM rows outweigh
          # heuristic-overlap rows so the LIVE haircut is an outcome signal.
          private_class_method def self.weighted_judge_mean(opts = {})
            rows = Array(opts[:rows])
            return nil if rows.empty?

            have_src = rows.any? { |r| !r[:judge_source].to_s.empty? }
            if have_src && defined?(Reward) && Reward.respond_to?(:judge_sample_weight)
              num = 0.0
              den = 0.0
              rows.each do |r|
                score = r[:score] ? r[:score].to_f : { true => 1.0, false => 0.0 }[r[:success]]
                next if score.nil?

                wt = Reward.judge_sample_weight(source: r[:judge_source]).to_f
                num += score * wt
                den += wt
              end
              return den.positive? ? (num / den).round(3) : nil
            end

            jsum = rows.sum { |r| r[:score] ? r[:score].to_f : { true => 1.0, false => 0.0 }[r[:success]] }
            (jsum / rows.length).round(3)
          rescue StandardError
            nil
          end

          # When R3 proxy_distrust or the judge–proxy gap is high, do not treat
          # boolean win-rate as the live reward. Blend toward judge_mean (or
          # shrink toward 0.5 when no judge samples exist).
          private_class_method def self.discount_success_rate(opts = {})
            proxy = opts[:proxy].to_f
            distrust = opts[:distrust].to_f.clamp(0.0, 1.0)
            return proxy.round(3) if distrust <= 0.05

            judge = opts[:judge]
            blended = if judge.nil?
                        proxy - ((proxy - 0.5) * distrust)
                      else
                        (proxy * (1.0 - distrust)) + (judge.to_f * distrust)
                      end
            blended.clamp(0.0, 1.0).round(3)
          end

          # P29 — map score → verdict with the same thresholds as Reward.judge.
          private_class_method def self.verdict_for_score(opts = {})
            s = opts[:score].to_f
            return :solved if s >= 0.6
            return :partial if s >= 0.3

            :wrong
          end

          # Strip critic/red_team envelope prefixes so the injected block shows
          # the human ask, not "REQUEST:\n…\nANSWER:" / "GOAL:\n…\nPLAN:".
          private_class_method def self.display_task(opts = {})
            t = opts[:task].to_s.gsub(/\s+/, ' ').strip
            if t.match?(/\AREQUEST:\s*/i)
              body = t.sub(/\AREQUEST:\s*/i, '')
              body = body.split(/\bANSWER:\s*/i, 2).first.to_s
              t = body.strip
            elsif t.match?(/\AGOAL:\s*/i)
              body = t.sub(/\AGOAL:\s*/i, '')
              body = body.split(/\bPLAN:\s*/i, 2).first.to_s
              t = body.strip
            end
            t[0, 100]
          end

          # Prefer bare user goals over REQUEST:/GOAL: swarm envelopes when both
          # describe the same underlying attempt (offline_judge + critic sessions).
          # A pentest request should not spend its LEARNING lines on an OSINT
          # skill edit: rows that share request vocabulary come first (newest
          # first within each group); unrelated recent rows still fill the
          # block when nothing related exists.
          private_class_method def self.relevant_first(opts = {})
            rows = Array(opts[:rows])
            request = opts[:request].to_s
            return rows if request.strip.empty? || !defined?(SkillLoader)

            query = SkillLoader.tokens(text: request).uniq
            return rows if query.empty?

            related, other = rows.partition do |row|
              hay = SkillLoader.tokens(text: "#{row[:task]} #{row[:details]}")
              (hay & query).length >= 2 || (hay & query).any? { |tok| tok.length >= 6 }
            end
            related + other
          rescue StandardError
            Array(opts[:rows])
          end

          private_class_method def self.prefer_primary_tasks(opts = {})
            rows = Array(opts[:rows])
            return rows if rows.empty?

            scored = rows.map do |r|
              t = r[:task].to_s
              envelope = t.match?(/\A\s*(REQUEST:|GOAL:)/i) ? 1 : 0
              # Higher is better: bare task first, then newer (rows already newest-first)
              [r, -envelope]
            end
            # stable: keep relative order within same envelope rank
            scored.sort_by.with_index { |(_, rank), i| [rank, i] }.map(&:first)
          end

          private_class_method def self.cause_crumb(opts = {})
            d = opts[:details].to_s.gsub(/\s+/, ' ').strip
            d = d.gsub(/overlap=\S+/, '').gsub(/ratio=\S+/, '').strip
            return '' if d.empty?

            # Prefer explicit FLAW / CORRECTED crumbs; else verdict(score) head.
            if (m = d.match(/\bFLAW:\s*(.+)\z/i)) || (m = d.match(/\bFLAW:\s*([^|]+)/i))
              return m[1].to_s.strip[0, 120]
            end
            if (m = d.match(/\bCORRECTED:\s*(.+)\z/i))
              return "corrected: #{m[1].to_s.strip[0, 100]}"
            end

            d[0, 120]
          end

          # One-shot / on-load repair: rewrite tags+details where verdict label
          # disagrees with score (solved @ 0.3 etc.). Safe to call repeatedly.
          public_class_method def self.reconcile_verdict_tags!(opts = {})
            lock = learning_lock unless opts[:dry_run]
            return { repaired: 0 } unless File.exist?(LEARNING_FILE)

            dry = opts[:dry_run] ? true : false
            repaired = 0
            lines = File.readlines(LEARNING_FILE)
            out = lines.map do |l|
              r = JSON.parse(l, symbolize_names: true)
              next l if r[:decision_version]

              score = r.key?(:score) ? r[:score].to_f : nil
              next l if score.nil?

              want = verdict_for_score(score: score).to_s
              tags = Array(r[:tags]).map(&:to_s)
              stale = tags & %w[solved partial wrong unknown]
              next l if stale.empty? || stale.include?(want)

              repaired += 1
              next l if dry

              cleaned = tags - %w[solved partial wrong unknown]
              cleaned << want
              r[:tags] = cleaned
              # Fix leading "solved(0.3)" style details head when present
              det = r[:details].to_s
              r[:details] = det.sub(
                /\A(solved|partial|wrong|unknown)\(\d+(?:\.\d+)?\)/i,
                "#{want}(#{format('%.2f', score)})"
              )
              r[:success] = (score >= 0.6) if [true, false].include?(r[:success])
              "#{JSON.generate(r)}\n"
            rescue StandardError
              l
            end
            File.write(LEARNING_FILE, out.join) if !dry && repaired.positive?
            { repaired: repaired, dry_run: dry }
          rescue StandardError => e
            { repaired: 0, error: "#{e.class}: #{e.message}" }
          ensure
            learning_unlock(lock: lock) if lock
          end

          private_class_method def self.auto_introspect_enabled?
            return false unless defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash)

            PWN::Config::Env.dig(:ai, :agent, :auto_introspect) ? true : false
          rescue StandardError
            false
          end

          FAILURE_FINAL_RX = /\[pwn-ai\] (iteration budget exhausted|engine returned no message)|\b(i (was )?unable to|i could not|i couldn'?t|cannot proceed|failed to)\b/i

          # Derive a success signal stronger than "final answer non-empty":
          # look at the tool-failure ratio inside the just-completed turn AND
          # scan the final text for self-reported failure language. Without
          # this, auto_introspect logs ~100 % success and the negative-feedback
          # side of the learning loop never fires.
          private_class_method def self.infer_success(opts = {})
            final = opts[:final].to_s
            return false if final.strip.empty?
            return false if final.match?(FAILURE_FINAL_RX)

            sid = opts[:session_id]
            return true unless sid && defined?(PWN::AI::Sessions)

            entries = PWN::AI::Sessions.load(session_id: sid).last(200)
            tool    = entries.select { |e| e[:role].to_s == 'tool' }
            return true if tool.empty?

            bad = tool.count do |e|
              c = e[:content].to_s
              defined?(Reward) ? !Reward.semantic_ok(name: c[/^(\w+) →/, 1] || 'shell', raw: c)[:semantic_ok] : c.include?('"success":false')
            end
            (bad.to_f / tool.length) < 0.5
          rescue StandardError
            !final.strip.empty?
          end

          private_class_method def self.rl_skill_notes(opts = {})
            notes = []
            day = Time.now.utc.strftime('%Y-%m-%d')
            lesson = opts[:lesson].to_s.strip
            notes << { id: "lesson:#{Digest::SHA256.hexdigest(lesson)[0, 8]}", text: "[#{day}] #{lesson[0, 400]}" } unless lesson.empty?
            return notes unless defined?(Mistakes)

            rows = []
            if opts[:signature].to_s.strip.empty?
              rows = Mistakes.top(limit: 8, unresolved_only: false)
            else
              hit = Mistakes.find(signature: opts[:signature].to_s)
              rows = hit ? [hit] : []
            end
            req = opts[:request].to_s.downcase
            rows.each do |mistake|
              next unless mistake.is_a?(Hash)

              err = mistake[:error].to_s.downcase
              next if (err.include?('budget') || err.include?('iteration')) && !req.match?(/budget|iterat|exhaust/)

              fix = mistake[:fix].to_s
              sf = mistake[:structured_fix]
              trace = sf.is_a?(Hash) ? sf[:winning_trace].to_s : ''
              next if fix.empty? && trace.empty?

              sig = mistake[:signature].to_s
              next if sig.empty?

              bit = "[#{day}] [#{sig}] #{mistake[:tool]}: #{mistake[:error].to_s[0, 120]}"
              bit = "#{bit} — FIX: #{fix[0, 160]}" unless fix.empty?
              bit = "#{bit} trace: #{trace[0, 160]}" unless trace.empty?
              notes << { id: sig, text: bit }
            end
            notes.uniq { |n| n[:id] }.first(6)
          rescue StandardError
            notes
          end

          private_class_method def self.locate_skill_for_update(opts = {})
            return nil unless defined?(PWN::AI::Skills) && PWN::AI::Skills.is_a?(Hash)

            if opts[:name].to_s.strip.empty?
              query = opts[:query].to_s.downcase
              tokens = query.scan(/[a-z0-9_-]{3,}/).uniq
              return nil if tokens.empty?

              scored = PWN::AI::Skills.map do |name, meta|
                next unless meta.is_a?(Hash)

                hay = "#{name} #{meta[:description]} #{meta[:content]}".downcase
                score = tokens.count { |tok| hay.include?(tok) }
                [name.to_s, meta, score]
              end.compact
              best = scored.max_by { |_, _, score| score }
              return nil unless best && best[2] >= 2

              return { name: best[0], meta: best[1] }
            end

            key = opts[:name].to_s
            meta = PWN::AI::Skills[key.to_sym] || PWN::AI::Skills[key]
            if meta.nil? && defined?(PWN::Config::Mgmt)
              meta = PWN::AI::Skills[PWN::Config::Mgmt.sanitize_skill_name(name: key).to_sym]
              key = PWN::Config::Mgmt.sanitize_skill_name(name: key) if meta
            end
            return nil unless meta.is_a?(Hash)

            { name: key.to_s, meta: meta }
          rescue StandardError
            nil
          end

          private_class_method def self.skill_body_without_frontmatter(opts = {})
            meta = opts[:meta] || {}
            raw = meta[:content].to_s
            return raw unless defined?(PWN::Config::Mgmt) && PWN::Config::Mgmt.respond_to?(:parse_skill_frontmatter)

            parsed = PWN::Config::Mgmt.parse_skill_frontmatter(content: raw)
            body = parsed[:body].to_s
            body.empty? ? raw : body
          rescue StandardError
            opts.dig(:meta, :content).to_s
          end

          private_class_method def self.skills_dir
            if defined?(PWN::Config::Mgmt) && PWN::Config::Mgmt.respond_to?(:pwn_skills_path)
              PWN::Config::Mgmt.pwn_skills_path
            else
              File.join(Dir.home, '.pwn', 'skills')
            end
          rescue StandardError
            File.join(Dir.home, '.pwn', 'skills')
          end

          private_class_method def self.transcript_text(opts = {})
            transcript = opts[:transcript] || []
            transcript.map do |e|
              "[#{e[:role]}] #{e[:content].to_s.gsub(/\s+/, ' ')[0, 400]}"
            end.join("\n")
          end

          private_class_method def self.introspective_lessons(opts = {})
            transcript = opts[:transcript] || []
            return [] unless defined?(PWN::AI::Agent::Learning::Reflect)
            return [] unless defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash) && PWN::Config::Env.dig(:ai, :module_reflection)

            req = "Analyse this pwn-ai session transcript and emit up to 5 durable, generalizable lessons (one per line, no numbering, imperative voice) that would make future runs faster or more reliable. Focus on tool selection, error recovery, and target-agnostic technique. Ignore trivia.\n\nTRANSCRIPT:\n#{transcript_text(transcript: transcript)}"
            resp = PWN::AI::Agent::Learning::Reflect.on(request: req, suppress_pii_warning: true)
            resp.to_s.lines.map(&:strip).reject(&:empty?).first(5)
          rescue StandardError
            []
          end

          private_class_method def self.heuristic_lessons(opts = {})
            transcript = opts[:transcript] || []
            lessons = []
            transcript.each do |e|
              c = e[:content].to_s
              next unless e[:role].to_s == 'tool'

              # R4 — only true dispatch failures (semantic_ok=false), NOT any
              # stdout containing the substring 'error'. This alone eliminated
              # 64/200 garbage lessons on the reference host.
              tool = c[/^(\w+) →/, 1] || 'tool'
              sem  = defined?(Reward) ? Reward.semantic_ok(name: tool, raw: c) : { semantic_ok: !c.include?('"success":false') }
              next if sem[:semantic_ok]

              err = sem[:err] || c[/"error":"([^"]{5,200})"/, 1] || c[0, 120]
              lessons << "When #{tool} fails with '#{err.to_s.gsub(/\s+/, ' ')[0, 120]}', try a different approach — do not retry verbatim."
            end
            if lessons.empty?
              asst = transcript.rfind { |e| e[:role].to_s == 'assistant' }
              lessons << "Approach that worked: #{asst[:content].to_s.strip[0, 200]}" if asst && !asst[:content].to_s.strip.empty?
            end
            lessons.uniq.first(5)
          end

          # P26 — is this CLAIM_RX hit worth spending a headless browser on?
          # Reject metric crumbs, OS/runtime banner lines, and bare versions.
          private_class_method def self.checkable_claim?(opts = {})
            c = opts[:claim].to_s.strip
            return false if c.empty? || c.length < 8
            return true if c.match?(/CVE-\d{4}-\d{4,7}/i)

            head = c[/\A[A-Za-z][\w.+-]*/].to_s
            return false if CLAIM_METRIC_WORDS.any? { |w| head.casecmp?(w) }
            # require full semver x.y.z for non-CVE claims
            return false unless c.match?(/\bv?\d+\.\d+\.\d+/)

            true
          rescue StandardError
            false
          end

          # Auto fact-check post-filter: local models hallucinate CVEs /
          # versions ~5-10x more than frontier ones. When the active engine is
          # :ollama, scan the final for CVE / version-shaped claims and hand
          # each to Extrospection.verify - refuted claims become
          # Mistakes(tool:'assumption') so KNOWN MISTAKES warns every future
          # run off that specific hallucination.
          private_class_method def self.fact_check_local_final(opts = {})
            eng = defined?(PWN::Config::Env) ? PWN::Config::Env.dig(:ai, :active).to_s.downcase.to_sym : nil
            return unless %i[ollama openwebui].include?(eng)
            return unless defined?(Extrospection) && Extrospection.respond_to?(:verify)

            claims = opts[:final].to_s.scan(CLAIM_RX).flatten.compact.uniq
            claims = claims.select { |c| checkable_claim?(claim: c) }.first(3)
            claims.each { |c| Extrospection.verify(claim: c, commit: true) }
          rescue StandardError => e
            warn "[pwn-ai/learning] fact_check swallowed: #{e.class}: #{e.message}"
          end

          # P12 — PRM-aware SFT trace: keep user + reward>0 tools (else first N) +
          # final assistant, truncate tool payloads. Drops system noise.
          private_class_method def self.compress_finetune_trace(opts = {})
            t = Array(opts[:transcript])
            cap = (opts[:max_tool_chars] || SFT_MAX_TOOL_CHARS).to_i
            fin_idx = t.rindex { |e| e[:role].to_s == 'assistant' && !e[:content].to_s.strip.empty? }
            return [] if fin_idx.nil?

            user_idx = t[0...fin_idx].rindex { |e| e[:role].to_s == 'user' }
            return [] if user_idx.nil?

            window = t[user_idx..fin_idx]
            tools = window.select { |e| e[:role].to_s == 'tool' }
            rewarded = tools.select { |e| e[:step_reward].to_i.positive? }
            tools = rewarded unless rewarded.empty?
            tools = tools.first(8)

            out = []
            out << { role: 'user', content: t[user_idx][:content].to_s[0, 2_000] }
            tools.each do |e|
              out << { role: 'tool', content: e[:content].to_s[0, cap] }
            end
            out << { role: 'assistant', content: t[fin_idx][:content].to_s[0, 4_000] }
            out
          rescue StandardError
            []
          end

          private_class_method def self.compress_exemplar(opts = {})
            sid = opts[:session_id]
            cap = opts[:max_msgs] || 6
            t = PWN::AI::Sessions.load(session_id: sid)
            return [] if t.nil? || t.empty?

            # Prefer the LAST non-empty assistant as the exemplar final.
            # Blank assistants (common when a prior local-model turn stopped
            # with empty content / eval_count=1) must never be few-shot into
            # the next Ollama turn — Qwen/abliterated builds then echo the
            # empty final and the agent loop returns "" to the user.
            fin_idx = t.rindex { |e| e[:role].to_s == 'assistant' && !e[:content].to_s.strip.empty? }
            return [] if fin_idx.nil?

            fin = t[fin_idx]
            # Pair with the nearest preceding user so multi-turn sessions do
            # not attach an unrelated first-user prompt to a later answer.
            user = t[0...fin_idx].reverse.find { |e| e[:role].to_s == 'user' }
            return [] unless user

            # C4 — minimal sufficient trace: prefer steps PRM tagged reward>0
            # scoped to the window between that user and the final answer.
            user_idx = t[0...fin_idx].rindex { |e| e.equal?(user) || (e[:role].to_s == 'user' && e[:content] == user[:content]) } || 0
            window = t[user_idx..fin_idx] || []
            tools = window.select { |e| e[:role].to_s == 'tool' }
            rewarded = tools.select { |e| e[:step_reward].to_i.positive? }
            tools = rewarded unless rewarded.empty?
            tools = tools.first([cap - 2, 0].max)

            # Emit a SINGLE user/assistant pair (never consecutive assistant
            # turns). Many local chat templates (Qwen3, Llama-3) collapse or
            # early-stop when two assistant messages land back-to-back with
            # no user between them — observed as done_reason=stop, eval_count=1,
            # empty content, no tool_calls.
            tool_bits = tools.map { |e| e[:content].to_s[0, 220] }.reject { |s| s.strip.empty? }
            body = +''
            unless tool_bits.empty?
              body << "[exemplar tools]\n"
              tool_bits.each_with_index { |s, i| body << "#{i + 1}. #{s}\n" }
              body << "\n"
            end
            body << "[exemplar final]\n#{fin[:content].to_s.strip[0, 400]}"
            return [] if fin[:content].to_s.strip.empty?

            [
              { role: 'user', content: "[exemplar] #{user[:content].to_s[0, 400]}" },
              { role: 'assistant', content: body }
            ]
          rescue StandardError
            []
          end

          private_class_method def self.sharegpt_role(opts = {})
            case opts[:role].to_s
            when 'user'      then 'human'
            when 'assistant' then 'gpt'
            when 'tool'      then 'observation'
            else 'system'
            end
          end

          private_class_method def self.build_skill_from_session(opts = {})
            session_id = opts[:session_id]
            name       = opts[:name]
            transcript = PWN::AI::Sessions.load(session_id: session_id)
            # C4 — minimal sufficient trace: only steps PRM tagged reward>0
            pool = transcript.select { |e| %w[tool assistant].include?(e[:role].to_s) }
            rewarded = pool.select { |e| e[:step_reward].to_i.positive? }
            pool = rewarded unless rewarded.empty?
            steps = pool.map { |e| "- **#{e[:role]}**: #{e[:content].to_s.strip[0, 300]}" }
            user = transcript.find { |e| e[:role].to_s == 'user' }
            goal = user ? user[:content].to_s.strip[0, 200] : name
            <<~MD
              # #{name.tr('_-', ' ').capitalize}

              _Auto-distilled by PWN::AI::Agent::Learning::Learning from session `#{session_id}` on #{Time.now.utc.iso8601}._

              ## Goal
              #{goal}

              ## Observed Procedure
              #{steps.join("\n")}

              ## Notes
              Refine this skill by editing #{name}.md under ~/.pwn/skills.
            MD
          end

          # M1 — greedy cosine clustering over :lesson embeddings, then ask
          # Reflect to merge each cluster into ONE ≤120-char imperative.
          private_class_method def self.semantic_merge(opts = {})
            mem = opts[:mem]
            lessons = mem.select { |_k, v| v[:category].to_s == 'lesson' }
            return [] if lessons.length < 4

            idx = PWN::AI::Memory::Index.refresh(mem: mem)
            removed = []
            done = {}
            lessons.each_key do |k|
              next if done[k]

              va = idx.dig(k, :vec)
              next unless va

              cluster = lessons.keys.select do |k2|
                next false if k2 == k || done[k2]

                vb = idx.dig(k2, :vec)
                vb && PWN::AI::Memory::Index.send(:cosine, a: va, b: vb) >= 0.92
              end
              next if cluster.empty?

              group = ([k] + cluster).map { |kk| mem[kk][:value].to_s }
              merged = merge_cluster(values: group)
              mem[k][:value]      = merged
              mem[k][:source]     = 'consolidate'
              mem[k][:confidence] = 0.8
              mem[k][:importance] = [(mem[k][:importance] || 0.5).to_f, 0.7].max
              cluster.each do |kk|
                removed << kk
                done[kk] = true
              end
              done[k] = true
            end
            removed
          rescue StandardError
            []
          end

          private_class_method def self.merge_cluster(opts = {})
            values = opts[:values]
            if defined?(Reflect) && PWN::Config::Env.dig(:ai, :module_reflection)
              req = "Merge these near-duplicate lessons into ONE imperative sentence (≤120 chars, no preamble):\n#{values.map { |v| "- #{v[0, 200]}" }.join("\n")}"
              r = Reflect.on(request: req, suppress_pii_warning: true).to_s.strip.lines.first.to_s.strip
              return r[0, 200] unless r.empty?
            end
            values.min_by(&:length)[0, 200]
          rescue StandardError
            values.first[0, 200]
          end

          # Supported Method Parameters::
          # result = PWN::AI::Agent::Learning::Learning.prune_outcomes!(
          #   dry_run: 'optional - Boolean (default false)',
          #   max_rows: 'optional - hard cap (default MAX_OUTCOME_ROWS)',
          #   retain_days: 'optional - age floor for low-value drop',
          #   recent_days: 'optional - always keep newer than this'
          # )
          #
          # Keep gold RL rows (success+score>=0.6+session_id), recent window,
          # high-value tags, and near-miss failures. Dedupe by task+success
          # keeping best score. Truncate details. Never sacrifices exemplar pool.

          public_class_method def self.prune_outcomes!(opts = {})
            lock = learning_lock unless opts[:dry_run]
            dry = opts[:dry_run] ? true : false
            max_rows = (opts[:max_rows] || MAX_OUTCOME_ROWS).to_i
            retain_days = (opts[:retain_days] || OUTCOME_RETAIN_DAYS).to_f
            recent_days = (opts[:recent_days] || OUTCOME_RECENT_DAYS).to_f
            details_max = (opts[:details_max] || OUTCOME_DETAILS_MAX).to_i
            gold_min = (opts[:gold_min_score] || GOLD_MIN_SCORE).to_f

            return { kept: 0, removed: 0, skipped: true } unless File.exist?(LEARNING_FILE)

            before_bytes = File.size(LEARNING_FILE)
            rows = File.readlines(LEARNING_FILE).map do |line|
              JSON.parse(line, symbolize_names: true)
            rescue JSON::ParserError
              nil
            end
            malformed = rows.count { |row| !row.is_a?(Hash) }
            if malformed.positive?
              return { state: 'blocked', aborted: true, reason: 'malformed_learning_rows', malformed_rows: malformed,
                       kept: rows.length, removed: 0, bytes_before: before_bytes, bytes_after: before_bytes, dry_run: dry }
            end

            now = Time.now.utc
            age_days = lambda do |r|
              (now - Time.parse(r[:timestamp].to_s)) / 86_400.0
            rescue StandardError
              999.0
            end

            protected_row = lambda do |r|
              tags = Array(r[:tags]).map(&:to_s)
              a = age_days.call(r)
              return true if a <= recent_days
              return true if r[:success] == true && r.key?(:score) && r[:score].to_f >= gold_min && r[:session_id].to_s != ''
              return true if r[:success] == true && !r.key?(:score) && r[:session_id].to_s != '' && a <= retain_days
              return true if tags.intersect?(HIGH_VALUE_TAGS)
              return true if r[:success] == false && r.key?(:score) && r[:score].to_f >= 0.5

              false
            end

            rows.reject! { |r| r[:task].to_s.strip.empty? }

            best = {}
            rows.each do |r|
              key = [r[:task].to_s.strip.downcase.gsub(/\s+/, ' ')[0, 160], r[:success].to_s]
              prev = best[key]
              if prev.nil?
                best[key] = r
              else
                ps = prev.key?(:score) ? prev[:score].to_f : -1.0
                rs = r.key?(:score) ? r[:score].to_f : -1.0
                better = rs > ps || (rs == ps && r[:timestamp].to_s > prev[:timestamp].to_s)
                better ||= protected_row.call(r) && !protected_row.call(prev)
                best[key] = r if better
              end
            end
            deduped = best.values
            removed_dupes = rows.size - deduped.size

            truncated = 0
            deduped.each do |r|
              d = r[:details].to_s
              next if d.bytesize <= details_max

              r[:details] = "#{d[0, details_max]}…[compacted]"
              truncated += 1
            end

            protected, unprotected = deduped.partition { |r| protected_row.call(r) }

            kept_unprot = unprotected.reject do |r|
              a = age_days.call(r)
              tags = Array(r[:tags]).map(&:to_s)
              score = r.key?(:score) ? r[:score].to_f : 1.0
              noise_tags = (tags - LOW_VALUE_ONLY_TAGS).empty? && tags.any?
              a > retain_days && noise_tags && score < 0.4
            end

            gold = (protected + kept_unprot).select do |r|
              r[:success] == true && r[:session_id].to_s != '' &&
                (!r.key?(:score) || r[:score].to_f >= gold_min)
            end
            if gold.size < EXEMPLARS_POOL_MIN
              need = EXEMPLARS_POOL_MIN - gold.size
              extra = unprotected.select { |r| r[:success] == true && r[:session_id].to_s != '' }
                                 .sort_by { |r| r[:timestamp].to_s }
                                 .last(need)
              kept_unprot = (kept_unprot + extra).uniq
            end

            fails = (protected + kept_unprot).reject { |r| r[:success] == true }
            if fails.size < FAILURE_WINDOW_MIN
              need = FAILURE_WINDOW_MIN - fails.size
              extra = unprotected.reject { |r| r[:success] == true }
                                 .sort_by { |r| r[:timestamp].to_s }
                                 .last(need)
              kept_unprot = (kept_unprot + extra).uniq
            end

            kept = (protected + kept_unprot).uniq
            if kept.size > max_rows
              prot_ids = protected.map { |r| r[:id] }.compact
              over = kept.size - max_rows
              victims = kept.reject { |r| prot_ids.include?(r[:id]) }
                            .sort_by { |r| r[:timestamp].to_s }
                            .first(over)
              v_ids = victims.map { |r| r[:id] }
              kept = kept.reject { |r| v_ids.include?(r[:id]) }
            end

            kept = kept.sort_by { |r| r[:timestamp].to_s }

            atomic_jsonl_write(path: LEARNING_FILE, rows: kept) unless dry

            {
              kept: kept.size,
              removed: rows.size - kept.size,
              deduped: removed_dupes,
              truncated_details: truncated,
              protected: protected.size,
              bytes_before: before_bytes,
              bytes_after: if dry
                             before_bytes
                           else
                             (File.exist?(LEARNING_FILE) ? File.size(LEARNING_FILE) : 0)
                           end,
              dry_run: dry
            }
          ensure
            learning_unlock(lock: lock) if lock
          end

          # Memory lean + outcome prune.
          public_class_method def self.lean!(opts = {})
            dry = opts[:dry_run] ? true : false
            out = { dry_run: dry }
            out[:memory] = if defined?(PWN::AI::Memory) && PWN::AI::Memory.respond_to?(:lean!)
                             PWN::AI::Memory.lean!(dry_run: dry)
                           else
                             { skipped: true }
                           end
            out[:memory_consolidate] = consolidate(max_entries: opts[:max_entries] || MAX_MEMORY_ENTRIES) unless dry
            out[:learning] = prune_outcomes!(
              dry_run: dry,
              max_rows: opts[:max_rows],
              retain_days: opts[:retain_days],
              recent_days: opts[:recent_days],
              details_max: opts[:details_max],
              gold_min_score: opts[:gold_min_score]
            )
            out
          end

          # One-shot lean across memory + learning + mistakes + sessions.
          # Called from auto_introspect (throttled) so the RL feedback loop
          # keeps ~/.pwn high-signal without a manual learning_gc_stores turn.
          # Supported Method Parameters::
          #   result = PWN::AI::Agent::Learning::Learning.gc_stores!(
          #     dry_run: 'optional - Boolean (default false)',
          #     current_session_id: 'optional - never delete this sessions id',
          #     max_entries: 'optional - Memory consolidate cap',
          #     max_rows: 'optional - learning.jsonl cap',
          #     retain_days: 'optional - outcome / session age floor'
          #   )
          public_class_method def self.gc_stores!(opts = {})
            dry = opts[:dry_run] ? true : false
            res = lean!(
              dry_run: dry,
              max_entries: opts[:max_entries],
              max_rows: opts[:max_rows],
              retain_days: opts[:retain_days],
              recent_days: opts[:recent_days],
              details_max: opts[:details_max],
              gold_min_score: opts[:gold_min_score]
            )
            res[:mistakes] = if defined?(Mistakes) && Mistakes.respond_to?(:lean!)
                               Mistakes.lean!(dry_run: dry)
                             else
                               { skipped: true }
                             end
            res[:policy] = if defined?(PWN::AI::Agent::Policy) && Policy.respond_to?(:lean!)
                             Policy.lean!(dry_run: dry)
                           else
                             { skipped: true }
                           end
            res[:sessions] = if defined?(PWN::AI::Sessions) && PWN::AI::Sessions.respond_to?(:lean!)
                               sess_opts = { dry_run: dry }
                               sid = opts[:current_session_id].to_s
                               sess_opts[:current_session_id] = sid unless sid.empty?
                               sess_opts[:retain_days] = opts[:retain_days] if opts.key?(:retain_days)
                               sess_opts[:max_files] = opts[:max_files] if opts.key?(:max_files)
                               PWN::AI::Sessions.lean!(**sess_opts)
                             else
                               { skipped: true }
                             end
            res
          end

          # True every PRUNE_EVERY_N_APPENDS rows, or once learning.jsonl
          # exceeds MAX_OUTCOME_ROWS (forces lean even if modulo miss).
          private_class_method def self.should_gc_stores?
            return true unless File.exist?(LEARNING_FILE)

            lines = File.foreach(LEARNING_FILE).count
            return true if lines >= MAX_OUTCOME_ROWS
            return true if lines.positive? && (lines % PRUNE_EVERY_N_APPENDS).zero?

            false
          rescue StandardError
            false
          end

          private_class_method def self.maybe_prune_outcomes!
            return unless File.exist?(LEARNING_FILE)

            lines = File.foreach(LEARNING_FILE).count
            return if lines < MAX_OUTCOME_ROWS && (lines % PRUNE_EVERY_N_APPENDS != 0)

            prune_outcomes!
          rescue StandardError => e
            warn "[pwn-ai/learning] maybe_prune_outcomes! swallowed: #{e.class}: #{e.message}"
          end

          private_class_method def self.atomic_jsonl_write(opts = {})
            return PWN::Config::Backup.transaction { atomic_jsonl_write(opts) } unless PWN::Config::Backup.active?

            path = opts[:path]
            rows = Array(opts[:rows])
            dir = File.dirname(path)
            FileUtils.mkdir_p(dir)
            PWN::Config::Backup.capture(path: path, label: 'learning') if File.exist?(path)
            tmp = File.join(dir, ".#{File.basename(path)}.#{Process.pid}.tmp")
            File.open(tmp, File::WRONLY | File::CREAT | File::TRUNC, 0o644) do |f|
              f.flock(File::LOCK_EX)
              rows.each { |r| f.puts(JSON.generate(r)) }
              f.flush
              f.fsync
            end
            File.rename(tmp, path)
          ensure
            FileUtils.rm_f(tmp) if defined?(tmp) && tmp && File.exist?(tmp)
          end

          # Supported Method Parameters::
          # PWN::AI::Agent::Learning::Learning.purge_noise
          #
          # One-shot GC of the pre-R1 garbage: drops every PWN::AI::Memory entry
          # matching the old `SUCCESS: <req> — <final>` / `Avoid repeating
          # failure pattern from <tool>: {"success":true` shapes. Run once
          # after upgrading; subsequent writes never produce these.

          public_class_method def self.purge_noise
            return PWN::AI::Memory.transaction(path: PWN::AI::Memory::MEMORY_FILE) { purge_noise } unless PWN::AI::Memory.transaction_owned?(path: PWN::AI::Memory::MEMORY_FILE)

            return { removed: 0 } unless defined?(PWN::AI::Memory)

            mem = nil
            load_err = nil
            begin
              mem = PWN::AI::Memory.load
            rescue StandardError => e
              load_err = e
            end
            if load_err
              warn "[pwn-ai/learning] purge_noise aborted (memory load failed): #{load_err.class}: #{load_err.message}"
              return { removed: 0, aborted: true, error: "#{load_err.class}: #{load_err.message}" }
            end
            before = mem.size
            mem.reject! do |_k, v|
              next false unless v[:category].to_s == 'lesson'

              val = v[:value].to_s
              val.start_with?('SUCCESS: ', 'FAILURE: ') ||
                val.match?(/\AAvoid repeating failure pattern from \w+: .{0,5}\{"success":true/)
            end
            PWN::AI::Memory.save(mem: mem, force: mem.empty?)
            { removed: before - mem.size, remaining: mem.size }
          end

          public_class_method def self.lesson_record(opts = {})
            text = opts[:text].to_s
            raise 'ERROR: text is required' if text.empty?

            store = lesson_store
            id = Digest::SHA256.hexdigest(text)[0, 12]
            store[id] ||= { id: id, text: text, state: 'candidate', successes: 0, contradictions: 0 }
            lesson_save(store: store)
            store[id]
          end

          public_class_method def self.lesson_observe(opts = {})
            id = opts[:id].to_s
            store = lesson_store
            row = store[id]
            return nil unless row

            if opts[:success]
              row[:successes] = row[:successes].to_i + 1
              row[:state] = 'verified' if row[:successes] >= 2
            else
              row[:contradictions] = row[:contradictions].to_i + 1
              row[:state] = 'demoted' if row[:contradictions] >= 2
            end
            store[id] = row
            lesson_save(store: store)
            row
          end

          public_class_method def self.lesson_prompt(opts = {})
            include_demoted = opts[:include_demoted] ? true : false
            lesson_store.values.filter_map do |row|
              next if !include_demoted && row[:state].to_s == 'demoted'

              tag = row[:state].to_s == 'verified' ? '' : '[UNVERIFIED] '
              "#{tag}#{row[:text]}"
            end.join("\n")
          end

          private_class_method def self.lesson_store
            return {} unless File.file?(LESSONS_FILE)

            raw = JSON.parse(File.read(LESSONS_FILE))
            raw.each_with_object({}) do |(k, v), acc|
              acc[k.to_s] = v.transform_keys(&:to_sym)
            end
          rescue StandardError
            {}
          end

          private_class_method def self.lesson_save(opts = {})
            FileUtils.mkdir_p(File.dirname(LESSONS_FILE))
            File.write(LESSONS_FILE, JSON.pretty_generate(opts[:store]))
          end

          private_class_method def self.learning_max_baks(opts = {})
            n = opts[:max_baks]
            return n.to_i if n.to_i.positive?
            return 5 unless defined?(PWN::Config::Env)

            v = PWN::Config::Env.dig(:ai, :agent, :learning, :max_baks)
            v.to_i.positive? ? v.to_i : 5
          rescue StandardError
            5
          end

          public_class_method def self.list_conflicted(opts = {})
            limit = (opts[:limit] || 50).to_i
            outcomes(limit: 500).select { |r| r[:status].to_s == 'conflicted' }.first(limit)
          end

          public_class_method def self.requeue_conflicted(opts = {})
            lock = learning_lock unless opts[:dry_run]
            dry = opts[:dry_run] ? true : false
            rows = list_conflicted(limit: 10_000)
            return { rescored: 0, dry_run: dry } if rows.empty? || dry

            n = 0
            rows.each do |r|
              next if r[:session_id].to_s.empty?

              transcript = PWN::AI::Sessions.load(session_id: r[:session_id])
              user_idx = transcript.rindex { |entry| entry[:role].to_s == 'user' }
              next unless user_idx

              request = transcript[user_idx][:content].to_s
              final = transcript[(user_idx + 1)..].reverse.find { |entry| entry[:role].to_s == 'assistant' }
              next unless final && (request == r[:task].to_s || display_task(task: request) == r[:task].to_s)

              outcome = Reward.judge(request: request, final: final[:content], session_id: r[:session_id], commit: false)
              fresh = note_outcome(
                task: request,
                session_id: r[:session_id],
                outcome: outcome,
                details: outcome[:rationale].to_s,
                tags: %w[requeue],
                judge_source: outcome[:source]
              )
              updated = File.readlines(LEARNING_FILE).map do |line|
                row = JSON.parse(line, symbolize_names: true)
                row.merge!(status: 'rejudged', rescore_id: fresh[:id]) if row[:id] == r[:id]
                "#{JSON.generate(row)}\n"
              end
              File.write(LEARNING_FILE, updated.join)
              n += 1
            end
            { rescored: n, dry_run: false }
          ensure
            learning_unlock(lock: lock) if lock
          end

          public_class_method def self.compact!(opts = {})
            # Compatibility option cannot override the shared total retention cap.
            opts[:max_baks]
            { pruned: 0, max_baks: PWN::Config::Backup::LIMIT, scope: 'global', legacy: 'explicit migration required' }
          end

          # Author(s):: 0day Inc. <support@0dayinc.com>

          public_class_method def self.authors
            "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
          end

          # Display Usage for this Module

          public_class_method def self.help
            puts "
              # Plan a full-snapshot evidence migration, or explicitly apply it.
              #{self}.migrate_evidence(
                dry_run: 'optional - Boolean; defaults true, false writes evidence and references',
                max_sessions: 'optional - Positive maximum source snapshots per transaction',
                nonblocking: 'optional - Boolean; defer instead of waiting for a cooperating learning writer',
                stop: 'optional - Cooperative stop callable checked between source snapshots'
              )

              # Restore an unchanged learning ledger before any source-session cleanup.
              #{self}.rollback_evidence(
                migration: 'required - SHA-256 migration ID from the ledger filename',
                dry_run: 'optional - validate rollback without replacing learning bytes; defaults to false'
              )

              # Persist derived PRM rewards without rewriting immutable supporting content.
              #{self}.annotate_evidence(
                session_id: 'required - canonical source session ID with retained evidence and no live transcript',
                rewards: 'required - Array of integer -1, 0, 1 or nil per bound tool row',
                binding: 'required - versioned Reward.prm_snapshot binding for the exact request turn and original action bytes'
              )

              # Read and verify the immutable evidence supporting one outcome.
              #{self}.evidence_transcript(row: 'required - outcome Hash including session_id and evidence_ref')

              # Resolve a legacy session ID to an unambiguous verified snapshot.
              #{self}.session_evidence(session_id: 'required - canonical source session ID')

              # Check complete evidence and unchanged source before releasing a pin.
              #{self}.evidence_complete?(row: 'required - outcome Hash including session_id and evidence_ref')
            "
            puts "USAGE:
              # Run note outcome and return its result
              #{self}.note_outcome(
                task: 'required - short description of what was attempted',
                success: 'required - Boolean, did the attempt achieve its goal',
                details: 'optional - free-form notes / error / evidence',
                rationale: 'optional - judge explanation retained for consistency checks',
                session_id: 'optional - PWN::AI::Sessions id this outcome belongs to',
                tags: 'optional - Array of String labels for later retrieval',
                score: 'optional - score value consumed by #note_outcome',
                outcome: 'optional - canonical Reward outcome; preserves evidence, verdict and training eligibility',
                judge_source: 'required - judge source value consumed by #note_outcome',
                predicted: 'optional - predicted value consumed by #note_outcome',
                confidence: 'optional - confidence value consumed by #note_outcome',
                engine: 'optional - engine value consumed by #note_outcome',
                verifier_verdict: 'optional - legacy diagnostic flag; cannot prove completion',
                verdict_class: 'optional - missing_artifact|wrong_path|unverified_claim|scope_miss|partial_coverage|style_only',
                remediation_hint: 'optional - one-line fix hint'
              )

              # List outcomes tagged conflicted (verifier PASS vs low judge).
              #{self}.list_conflicted(
                limit: 'optional - max entries (defaults to 50)'
              )

              # Rejudge conflicted outcomes from the original session; never boost scores blindly.
              #{self}.requeue_conflicted(
                dry_run: 'optional - true to count without writing'
              )

              # Report the shared global seven-generation retention policy.
              #{self}.compact!(
                max_baks: 'optional - legacy compatibility value; cannot override global seven-folder limit'
              )

              # Export an inert regression contract from a persisted verified failure.
              #{self}.regression_task(
                outcome_id: 'required - exact id in the recent learning ledger',
                request: 'required - complete original request matching the verifier digest',
                checks: 'required - independently authored file/json checks with relative paths and literal expected content'
              )

              # Run outcomes and return its result
              #{self}.outcomes(
                limit: 'optional - max entries returned newest-first (default 50)',
                success: 'optional - filter by Boolean outcome',
                tag: 'optional - filter by tag substring'
              )

              # Run stats and return its result
              #{self}.stats(
                include_submissions: 'optional - include the private submission totals; false skips the receipt scan used only for reporting'
              )

              # Run to context and return its result
              #{self}.to_context(
                limit: 'optional - number of recent outcomes to surface (default 5)',
                request: 'optional - original operator request; related outcomes are listed first'
              )

              # Run exemplars for and return its result
              #{self}.exemplars_for(
                request: 'required - current user request',
                limit: 'optional - max exemplar traces to return (default 1)',
                max_msgs: 'optional - cap on messages per exemplar (default 6)'
              )

              # Run export finetune and return its result
              #{self}.export_finetune(
                format: 'optional - format value consumed by #export_finetune (defaults to :sharegpt))',
                min_tools: 'optional - min tools value consumed by #export_finetune',
                min_score: 'optional - min score value consumed by #export_finetune',
                compress: 'optional - compress value consumed by #export_finetune',
                out: 'optional - out value consumed by #export_finetune'
              )

              # Run distill skill and return its result
              #{self}.distill_skill(
                name: 'required - snake_case name for the new skill',
                session_id: 'optional - PWN::AI::Sessions id to mine (uses its transcript)',
                content: 'optional - explicit markdown body; overrides transcript mining',
                references: 'optional - Array of reference URLs / CWE / CVE / ATT&CK ids',
                description: 'optional - description value consumed by #distill_skill'
              )

              # Fold RL artefacts (mistakes / structured_fix / an explicit lesson)
              #{self}.update_skill(
                dry_run: 'optional - dry run value consumed by #update_skill',
                lesson: 'optional - lesson value consumed by #update_skill',
                signature: 'optional - signature value consumed by #update_skill',
                request: 'optional - request value consumed by #update_skill (defaults to opts[:query])',
                query: 'optional - search query string',
                name: 'required - binary or identifier name'
              )

              # Run reflect and return its result
              #{self}.reflect(
                session_id: 'required - PWN::AI::Sessions id to analyse',
                dry_run: 'optional - when true, do not write to Memory/Skills (default false)'
              )

              # Called by Loop.run when PWN::Config::Env[:ai][:agent][:auto_introspect] is
              #{self}.auto_introspect(
                session_id: 'required - id of the just-completed session',
                request: 'optional - original user request (for outcome logging)',
                final: 'optional - final assistant answer (for outcome logging)',
                inline: 'optional - inline value consumed by #auto_introspect',
                predicted: 'optional - predicted value consumed by #auto_introspect',
                plan: 'optional - plan value consumed by #auto_introspect',
                ts_state: 'optional - ts state value consumed by #auto_introspect'
              )

              # Run flip last outcome and return its result
              #{self}.flip_last_outcome(
                session_id: 'optional - session id value consumed by #flip_last_outcome',
                reason: 'optional - reason value consumed by #flip_last_outcome'
              )

              # Run consolidate and return its result
              #{self}.consolidate(
                max_entries: 'optional - hard cap on PWN::AI::Memory size (default MAX_MEMORY_ENTRIES)'
              )

              # Run reset and return its result
              #{self}.reset

              # One-shot / on-load repair: rewrite tags+details where verdict label
              #{self}.reconcile_verdict_tags!(
                dry_run: 'optional - dry run value consumed by #reconcile_verdict_tags!'
              )

              # Run prune outcomes and return its result
              #{self}.prune_outcomes!(
                dry_run: 'optional - Boolean (default false)',
                max_rows: 'optional - hard cap (default MAX_OUTCOME_ROWS)',
                retain_days: 'optional - age floor for low-value drop',
                recent_days: 'optional - always keep newer than this',
                details_max: 'optional - details max value consumed by #prune_outcomes!',
                gold_min_score: 'optional - gold min score value consumed by #prune_outcomes!'
              )

              # Memory lean + outcome prune
              #{self}.lean!(
                dry_run: 'optional - dry run value consumed by #lean!',
                max_entries: 'optional - max entries value consumed by #lean!',
                max_rows: 'optional - max rows value consumed by #lean!',
                retain_days: 'optional - retain days value consumed by #lean!',
                recent_days: 'optional - recent days value consumed by #lean!',
                details_max: 'optional - details max value consumed by #lean!',
                gold_min_score: 'optional - gold min score value consumed by #lean!'
              )

              # One-shot lean across memory + learning + mistakes + sessions
              #{self}.gc_stores!(
                dry_run: 'optional - Boolean (default false)',
                current_session_id: 'optional - never delete this sessions id',
                max_entries: 'optional - Memory consolidate cap',
                max_rows: 'optional - learning.jsonl cap',
                retain_days: 'optional - outcome / session age floor',
                recent_days: 'optional - recent days value consumed by #gc_stores!',
                details_max: 'optional - details max value consumed by #gc_stores!',
                gold_min_score: 'optional - gold min score value consumed by #gc_stores!',
                max_files: 'optional - max files value consumed by #gc_stores!'
              )

              # One-shot GC of the pre-R1 garbage: drops every PWN::AI::Memory entry
              #{self}.purge_noise

              # Record a lesson as candidate (injected with [UNVERIFIED] until verified).
              #{self}.lesson_record(
                text: 'required - lesson text to quarantine'
              )

              # Count a success or contradiction against a lesson id.
              #{self}.lesson_observe(
                id: 'required - lesson id from #lesson_record',
                success: 'required - true to count a success, false for a contradiction'
              )

              # Prompt block of non-demoted lessons; candidates prefixed [UNVERIFIED].
              #{self}.lesson_prompt(
                include_demoted: 'optional - include demoted lessons (defaults to false)'
              )

              # Compare structured decisions, never infer verification from prose.
              #{self}.consistency_check(
                outcome: 'optional - canonical outcome to compare against success',
                success: 'required - boolean success flag'
              )

              # Append a disputed outcome to ~/.pwn/learning/disputed.jsonl.
              #{self}.disputed_save(
                entry: 'required - Hash of the disputed learning row'
              )

              # Compare measured ESR/ASR with the previous tick and record a regression lesson.
              #{self}.rsi_tick(
                request: 'optional - operator request that triggered this measurement',
                request_class: 'optional - Metrics.request_class label (default: the current mission class)'
              )

              # Print the AUTHOR(S) string for this module.
              #{self}.authors
            "
            constants.sort
          end
        end
      end
    end
  end
end
