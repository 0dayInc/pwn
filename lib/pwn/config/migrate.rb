# frozen_string_literal: true

require 'json'
require 'yaml'
require 'fileutils'
require 'time'
require 'digest'
require 'find'
require 'securerandom'

module PWN
  module Config
    # PWN::Config::Migrate — the ~/.pwn state **doctor** and **auto-migrator**.
    #
    # PWN persists a growing set of files under `~/.pwn` (encrypted config,
    # memory, learning outcomes, metrics, mistakes, extrospection, cron
    # jobs, agents, skills, sessions, swarm buses, …).  Each file is owned
    # by a different module and each release can add keys or change shape.
    # A user upgrading `gem install pwn` between two versions could
    # therefore hit `KeyError`, `NoMethodError for nil`, or a silent
    # empty-fallback because their on-disk state predates the new loader.
    #
    # `PWN::Config::Migrate` closes that gap.  It is called from:
    #
    #   * `pwn setup --migrate`       — explicit doctor + autofix
    #   * `PWN::Setup.check`          — read-only ~/.pwn state section
    #   * `PWN::Config::Mgmt.refresh_env`   — one-line drift warning on every launch
    #
    # It works by:
    #
    #   1. Stamping `~/.pwn/.schema` with `{ schema:, pwn_version:, at: }`
    #      the first time it runs.  Any release that changes the on-disk
    #      shape of a `~/.pwn` file bumps `SCHEMA_VERSION` here and appends
    #      an idempotent lambda to `MIGRATIONS`.
    #   2. Declaratively verifying every state file against its OWNING
    #      module's own loader (`STATE_FILES`) — no re-implemented parsers.
    #      If the raw file has bytes but the owner returned its
    #      empty-fallback, the file is flagged incompatible.
    #   3. Autofixing:  timestamped backup → ordered schema migrations →
    #      per-file repair (quarantine corrupt / re-seed missing) →
    #      `pwn.yaml` deep-key backfill (missing keys from the current
    #      `PWN::Config::Mgmt.env_template` are merged in-place under the user's
    #      values, then the vault is re-encrypted with the SAME key/iv).
    #
    # Everything is idempotent, dry-run capable, and never overwrites a
    # user-set value.
    module Migrate
      PWN_ROOT       = File.join(Dir.home, '.pwn')
      SCHEMA_FILE    = File.join(PWN_ROOT, '.schema')
      BACKUP_ROOT    = File.join(PWN_ROOT, 'backup')
      QUARANTINE_DIR = File.join(PWN_ROOT, 'quarantine')

      # Bump this whenever the shape of any file under ~/.pwn changes in a
      # way that requires a one-time transform.  Add the transform as an
      # entry in MIGRATIONS keyed by the NEW schema number.
      SCHEMA_VERSION = 27

      OK   = "\e[32mok\e[0m"
      BAD  = "\e[31mFAIL\e[0m"
      WARN = "\e[33mdrift\e[0m"

      # ──────────────────────────────────────────────────────────────────
      # Declarative registry of every persisted ~/.pwn artefact.
      #
      # Each entry knows how to (a) locate itself, (b) ask its owning
      # module to load it, and (c) decide whether the loaded shape is what
      # this pwn version expects.  Verifiers are intentionally SHALLOW —
      # they detect "loader gave up and returned the fallback" rather than
      # re-validating every key, so ownership stays with the module.
      #
      # :fix values:
      #   :quarantine — move the file aside; owner re-seeds on next write
      #   :vault      — deep-merge missing keys from PWN::Config::Mgmt.env_template
      #   :seed       — call the owner's idempotent seeder (dirs / defaults)
      #   :jsonl      — strip unparsable lines only (keeps good history)
      #   :skills     — PWN::Config::Mgmt.migrate_legacy_skills
      # ──────────────────────────────────────────────────────────────────
      STATE_FILES = {
        'pwn.yaml' => {
          owner: 'PWN::Config::Mgmt',
          kind: :vault,
          fix: :vault,
          verify: lambda { |p, _raw|
            return { ok: false, why: 'missing' } unless File.file?(p)

            enc = PWN::Vault.file_encrypted?(file: p)
            # Shape (missing keys vs env_template) is checked separately in
            # .vault_drift because it requires access to the legacy key or YubiKey.
            { ok: enc, why: enc ? nil : 'not encrypted (run PWN::Vault.create)' }
          }
        },
        'memory.json' => {
          owner: 'PWN::AI::Memory',
          kind: :json,
          fix: :quarantine,
          verify: lambda { |_p, raw|
            m = PWN::AI::Memory.load
            bad = m.reject { |_k, v| v.is_a?(Hash) && v.key?(:value) }
            { ok: !(m.empty? && raw.to_s.length > 4) && bad.empty?,
              why: bad.any? ? "#{bad.length} entries missing :value" : nil }
          }
        },
        'memory.idx' => {
          owner: 'PWN::AI::Memory::Index',
          kind: :blob,
          fix: :quarantine,
          verify: ->(_p, _raw) { { ok: true } }
        },
        'learning.jsonl' => {
          owner: 'PWN::AI::Agent::Learning::Learning',
          kind: :jsonl,
          fix: :jsonl,
          verify: :jsonl
        },
        'preferences.jsonl' => {
          owner: 'PWN::AI::Agent::Learning::Reward',
          kind: :jsonl,
          fix: :jsonl,
          verify: :jsonl
        },
        'metrics.json' => {
          owner: 'PWN::AI::Agent::Metrics',
          kind: :json,
          fix: :quarantine,
          verify: lambda { |_p, raw|
            m = PWN::AI::Agent::Metrics.load
            fell_back = m == { tools: {}, updated_at: nil } && raw.to_s.length > 4
            { ok: m.is_a?(Hash) && m.key?(:tools) && !fell_back,
              why: fell_back ? 'loader fell back to empty (unparsable / wrong shape)' : nil }
          }
        },
        'mistakes.json' => {
          owner: 'PWN::AI::Agent::Learning::Mistakes',
          kind: :json,
          fix: :quarantine,
          verify: lambda { |_p, raw|
            m = PWN::AI::Agent::Learning::Mistakes.load
            fell_back = m.empty? && raw.to_s.length > 4
            { ok: m.is_a?(Hash) && !fell_back, why: fell_back ? 'loader fell back to {}' : nil }
          }
        },
        'extrospection.json' => {
          owner: 'PWN::AI::Agent::Extrospection',
          kind: :json,
          fix: :quarantine,
          verify: lambda { |_p, raw|
            m = PWN::AI::Agent::Extrospection.load
            shape = m.is_a?(Hash) && m.key?(:observations) && m[:observations].is_a?(Array)
            fell_back = shape && m[:snapshot].to_h.empty? && m[:observations].empty? && raw.to_s.length > 8
            { ok: shape && !fell_back, why: shape ? nil : 'missing :observations array' }
          }
        },
        'reward_sentinel.json' => {
          owner: 'PWN::AI::Agent::Learning::Reward',
          kind: :json,
          fix: :quarantine,
          verify: ->(_p, _raw) { { ok: true } }
        },
        'agents.yml' => {
          owner: 'PWN::AI::Agent::Swarm',
          kind: :yaml,
          fix: :quarantine,
          verify: lambda { |_p, raw|
            m = PWN::AI::Agent::Swarm.personas
            fell_back = m.empty? && raw.to_s.strip.length > 4
            bad = m.reject { |_k, v| v.is_a?(Hash) && v[:role] }
            { ok: !fell_back && bad.empty?,
              why: (fell_back && 'loader fell back to {}') || (bad.any? && "#{bad.length} personas missing :role") || nil }
          }
        },
        'cron/jobs.yml' => {
          owner: 'PWN::AI::Cron',
          kind: :yaml,
          fix: :seed,
          verify: lambda { |_p, raw|
            j = PWN::AI::Cron.list
            fell_back = j.empty? && raw.to_s.strip.length > 8
            bad = j.reject { |_id, v| v.is_a?(Hash) && v[:schedule] }
            { ok: !fell_back && bad.empty?,
              why: (fell_back && 'loader fell back to {}') || (bad.any? && "#{bad.length} jobs missing :schedule") || nil }
          }
        },
        'skills/' => {
          owner: 'PWN::Config::Mgmt',
          kind: :dir,
          fix: :skills,
          verify: lambda { |p, _raw|
            return { ok: true } unless File.directory?(p)

            legacy = Dir.glob(File.join(p, '*.{rb,md,txt,skill,yml,yaml}')).length
            { ok: legacy.zero?, why: legacy.zero? ? nil : "#{legacy} legacy flat skill file(s)" }
          }
        },
        'sessions/' => { owner: 'PWN::AI::Sessions', kind: :dir, fix: :seed, verify: ->(_p, _r) { { ok: true } } },
        'swarm/' => { owner: 'PWN::AI::Agent::Swarm', kind: :dir, fix: :seed, verify: ->(_p, _r) { { ok: true } } },
        'curriculum/' => { owner: 'PWN::AI::Agent::Learning::Curriculum', kind: :dir, fix: :seed, verify: ->(_p, _r) { { ok: true } } },
        'finetune/' => { owner: 'PWN::AI::Agent::Learning::Curriculum', kind: :dir, fix: :seed, verify: ->(_p, _r) { { ok: true } } },
        'extrospection/' => { owner: 'PWN::AI::Agent::Extrospection', kind: :dir, fix: :seed, verify: ->(_p, _r) { { ok: true } } }
      }.freeze

      # Ordered, idempotent one-shot transforms.  Key == the schema number
      # a ~/.pwn tree is AT after the lambda runs.  Add a new entry every
      # time SCHEMA_VERSION is bumped.  Each lambda receives (root, io).
      MIGRATIONS = {
        1 => lambda { |root, io|
          # v0 → v1 : agentskills.io directory layout + seeded RL cron jobs
          #           + ensure all state subdirs exist.
          %w[skills sessions swarm cron curriculum finetune extrospection].each do |d|
            FileUtils.mkdir_p(File.join(root, d))
          end
          r = begin
            PWN::Config::Mgmt.migrate_legacy_skills
          rescue StandardError
            { migrated: 0 }
          end
          io.puts "    · migrate_legacy_skills → #{r[:migrated]} converted" if r[:migrated].to_i.positive?
          PWN::Config::Mgmt.install_default_skills if defined?(PWN::Config::Mgmt)
          PWN::AI::Cron.install_defaults if defined?(PWN::AI::Cron)
        },
        2 => lambda { |root, io|
          path = File.join(root, 'agents.yml')
          r = if defined?(PWN::AI::Agent::Swarm) && PWN::AI::Agent::Swarm.respond_to?(:migrate_personas)
                PWN::AI::Agent::Swarm.migrate_personas(path: path)
              else
                { changed: false }
              end
          io.puts "    · agents.yml #{Array(r[:patched]).join(', ')}" if r[:changed]
        },
        3 => lambda { |root, io|
          path = File.join(root, 'agents.yml')
          next unless File.file?(path)

          raw = YAML.safe_load_file(path, permitted_classes: [Symbol], aliases: true)
          next unless raw.is_a?(Hash)

          patched = 0
          raw.each_value do |persona|
            next unless persona.is_a?(Hash)
            next if persona.key?('model') || persona.key?(:model)

            persona['model'] = nil
            patched += 1
          end
          next if patched.zero?

          File.write(path, YAML.dump(raw))
          io.puts "    · agents.yml added default model to #{patched} personas"
        },
        4 => lambda { |_root, io, vault_opts = {}|
          io.puts '    · pwn.yaml ai_sandbox, ai_router, model_routes task classes'
          PWN::Config::Migrate.backfill_vault(vault_opts.merge(io: io))
        },
        5 => lambda { |_root, io, vault_opts = {}|
          io.puts '    · pwn.yaml ai.agent.skill_review'
          PWN::Config::Migrate.backfill_vault(vault_opts.merge(io: io))
        },
        6 => lambda { |_root, io, vault_opts = {}|
          io.puts '    · pwn.yaml ai.tui.theme'
          PWN::Config::Migrate.backfill_vault(vault_opts.merge(io: io))
        },
        7 => lambda { |_root, io, vault_opts = {}|
          io.puts '    · pwn.yaml ai.tui.theme.title'
          PWN::Config::Migrate.backfill_vault(vault_opts.merge(io: io))
        },
        8 => lambda { |_root, io|
          io.puts '    · guarded session_cleanup default cron payload and job'
          PWN::AI::Cron.install_defaults
        },
        9 => lambda { |_root, io, vault_opts = {}|
          io.puts '    · pwn.yaml plugins.meshtastic.channel short_name'
          PWN::Config::Migrate.backfill_vault(vault_opts.merge(io: io))
        },
        10 => lambda { |_root, io, vault_opts = {}|
          io.puts '    · pwn.yaml ai reasoning_effort for anthropic, gemini, ollama, openwebui'
          PWN::Config::Migrate.backfill_vault(vault_opts.merge(io: io))
        },
        11 => lambda { |_root, io|
          io.puts '    · versioned housekeeping policy and managed session_cleanup helper'
          PWN::AI::Cron.install_defaults
        },
        12 => lambda { |root, io|
          io.puts '    · global seven-folder recovery policy; legacy relocation remains explicit'
          PWN::Config::Backup.configure(root: File.join(root, 'backup'))
        },
        13 => lambda { |_root, io, vault_opts = {}|
          io.puts '    · pwn.yaml optional Gemini, Open WebUI and Anthropic authentication settings'
          PWN::Config::Migrate.backfill_vault(vault_opts.merge(io: io))
        },
        14 => lambda { |root, io|
          io.puts '    · session cleanup and cron constants now live under PWN::AI and PWN::Config'
          path = File.join(root, 'cron', 'jobs.yml')
          return unless File.file?(path) && !File.symlink?(path)

          raw = File.binread(path)
          updated = raw.gsub('PWN::SessionCleanup', 'PWN::AI::Sessions::Cleanup').gsub('PWN::Cron', 'PWN::AI::Cron')
          return if updated == raw

          temporary = "#{path}.#{SecureRandom.hex(8)}.tmp"
          File.open(temporary, File::WRONLY | File::CREAT | File::EXCL, 0o600) { |file| file.write(updated) }
          File.rename(temporary, path)
          io.puts '    · rewritten stored cron payloads'
        },
        15 => lambda { |root, io|
          io.puts '    · module skills follow current PWN namespaces'
          skills = File.join(root, 'skills')
          FileUtils.mkdir_p(skills)
          PWN::AI::ModuleSkills.install(pwn_skills_path: skills) if defined?(PWN::AI::ModuleSkills)
        },
        16 => lambda { |root, io|
          io.puts '    · regrouped namespaces and module skills'
          path = File.join(root, 'cron', 'jobs.yml')
          if File.file?(path) && !File.symlink?(path)
            raw = File.binread(path)
            updated = raw.dup
            {
              'PWN::AI::Agent::TransparentBrowser' => 'PWN::AI::Agent::Tasks::TransparentBrowser',
              'PWN::AI::Agent::BurpSuite' => 'PWN::AI::Agent::Tasks::BurpSuite',
              'PWN::AI::Agent::HackerOne' => 'PWN::AI::Agent::Tasks::HackerOne',
              'PWN::AI::Agent::Assembly' => 'PWN::AI::Agent::Tasks::Assembly',
              'PWN::AI::Agent::GQRX' => 'PWN::AI::Agent::Tasks::GQRX',
              'PWN::AI::Agent::SAST' => 'PWN::AI::Agent::Tasks::SAST',
              'PWN::AI::Agent::BTC' => 'PWN::AI::Agent::Tasks::BTC',
              'PWN::WWW::AppCobaltIO' => 'PWN::Bounty::AppCobaltIO',
              'PWN::WWW::WaybackMachine' => 'PWN::Recon::WaybackMachine',
              'PWN::WWW::Duckduckgo' => 'PWN::Recon::Duckduckgo',
              'PWN::WWW::BugCrowd' => 'PWN::Bounty::BugCrowd',
              'PWN::WWW::Checkip' => 'PWN::Recon::Checkip',
              'PWN::WWW::GitHub' => 'PWN::SCM::Github',
              'PWN::WWW::Google' => 'PWN::Recon::Google',
              'PWN::WWW::Synack' => 'PWN::Bounty::Synack',
              'PWN::WWW::Torch' => 'PWN::Recon::Torch',
              'PWN::WWW::Bing' => 'PWN::Recon::Bing',
              'PWN::Scan::BlackDuckBinaryAnalysis' => 'PWN::SBOM::BlackDuckBinaryAnalysis',
              'PWN::Scan::Semgrep' => 'PWN::SAST::Semgrep',
              'PWN::Scan::SBOM' => 'PWN::SBOM::SBOM',
              'PWN::Scan::K8s' => 'PWN::SBOM::K8s',
              'PWN::DB::JSONPathify' => 'PWN::Runtime::JSONPath',
              'PWN::FFI::AdalmPluto' => 'PWN::Hardware::SDR::AdalmPluto',
              'PWN::FFI::DSPNative' => 'PWN::Hardware::SDR::DSPNative',
              'PWN::FFI::SoapySDR' => 'PWN::Hardware::SDR::SoapySDR',
              'PWN::FFI::Capstone' => 'PWN::RE::Capstone',
              'PWN::FFI::Keystone' => 'PWN::RE::Keystone',
              'PWN::FFI::HackRF' => 'PWN::Hardware::SDR::HackRF',
              'PWN::FFI::RTLSdr' => 'PWN::Hardware::SDR::RTLSdr',
              'PWN::FFI::Liquid' => 'PWN::Hardware::SDR::Liquid',
              'PWN::FFI::Stdio' => 'PWN::Runtime::Stdio',
              'PWN::FFI::FFTW' => 'PWN::Hardware::SDR::FFTW',
              'PWN::FFI::Volk' => 'PWN::Hardware::SDR::Volk'
            }.each { |old, newc| updated = updated.gsub(old, newc) }
            updated = updated.gsub(/PWN::AI::Agent::Engagement(?!Memory|\w)/, 'PWN::Engagement')
            unless updated == raw
              temporary = "#{path}.#{SecureRandom.hex(8)}.tmp"
              File.open(temporary, File::WRONLY | File::CREAT | File::EXCL, 0o600) { |file| file.write(updated) }
              File.rename(temporary, path)
              io.puts '    · rewritten stored cron payloads'
            end
          end
          skills = File.join(root, 'skills')
          FileUtils.mkdir_p(skills)
          PWN::AI::ModuleSkills.install(pwn_skills_path: skills) if defined?(PWN::AI::ModuleSkills)
        },
        17 => lambda { |root, io|
          io.puts '    · engagement memory lives under PWN::Engagement::Memory'
          path = File.join(root, 'cron', 'jobs.yml')
          if File.file?(path) && !File.symlink?(path)
            raw = File.binread(path)
            updated = raw.gsub('PWN::AI::Agent::EngagementMemory', 'PWN::Engagement::Memory')
            updated = updated.gsub('pwn/ai/agent/engagement_memory', 'pwn/engagement/memory')
            unless updated == raw
              temporary = "#{path}.#{SecureRandom.hex(8)}.tmp"
              File.open(temporary, File::WRONLY | File::CREAT | File::EXCL, 0o600) { |file| file.write(updated) }
              File.rename(temporary, path)
              io.puts '    · rewritten stored cron payloads'
            end
          end
          skills = File.join(root, 'skills')
          FileUtils.mkdir_p(skills)
          PWN::AI::ModuleSkills.install(pwn_skills_path: skills) if defined?(PWN::AI::ModuleSkills)
        },
        18 => lambda { |root, io|
          io.puts '    · agent learning, vuln gen, and report formats follow current namespaces'
          path = File.join(root, 'cron', 'jobs.yml')
          if File.file?(path) && !File.symlink?(path)
            raw = File.binread(path)
            updated = raw.dup
            [
              ['PWN::AI::Agent::VulnGen', 'PWN::AI::Agent::Tasks::VulnGen'],
              ['PWN::AI::Agent::Curriculum', 'PWN::AI::Agent::Learning::Curriculum'],
              ['PWN::AI::Agent::Mistakes', 'PWN::AI::Agent::Learning::Mistakes'],
              ['PWN::AI::Agent::Reflect', 'PWN::AI::Agent::Learning::Reflect'],
              ['PWN::AI::Agent::Reward', 'PWN::AI::Agent::Learning::Reward'],
              ['PWN::Reports::HTMLFooter', 'PWN::Reports::Format::HTMLFooter'],
              ['PWN::Reports::HTMLHeader', 'PWN::Reports::Format::HTMLHeader'],
              ['PWN::Reports::Markdown', 'PWN::Reports::Format::Markdown'],
              ['PWN::Reports::SARIF', 'PWN::Reports::Format::SARIF'],
              ['PWN::Reports::HTML', 'PWN::Reports::Format::HTML'],
              ['PWN::Reports::JSON', 'PWN::Reports::Format::JSON'],
              ['PWN::Reports::CSV', 'PWN::Reports::Format::CSV'],
              ['PWN::Reports::PDF', 'PWN::Reports::Format::PDF'],
              ['PWN::Reports::XML', 'PWN::Reports::Format::XML']
            ].each { |old, newc| updated = updated.gsub(old, newc) }
            updated = updated.gsub(/PWN::AI::Agent::Learning(?!::)/, 'PWN::AI::Agent::Learning::Learning')
            updated = updated.gsub(/PWN::AI::Agent::Learning::(?!Curriculum\b|Mistakes\b|Reflect\b|Reward\b|Learning\b)/, 'PWN::AI::Agent::Learning::Learning::')
            unless updated == raw
              temporary = "#{path}.#{SecureRandom.hex(8)}.tmp"
              File.open(temporary, File::WRONLY | File::CREAT | File::EXCL, 0o600) { |file| file.write(updated) }
              File.rename(temporary, path)
              io.puts '    · rewritten stored cron payloads'
            end
          end
          skills = File.join(root, 'skills')
          FileUtils.mkdir_p(skills)
          PWN::AI::ModuleSkills.install(pwn_skills_path: skills) if defined?(PWN::AI::ModuleSkills)
        },
        19 => lambda { |root, io|
          io.puts '    · provider vault keys nest under ai.providers'
          skills = File.join(root, 'skills')
          FileUtils.mkdir_p(skills)
          PWN::AI::ModuleSkills.install(pwn_skills_path: skills) if defined?(PWN::AI::ModuleSkills)
        },
        20 => lambda { |_root, io, vault_opts = {}|
          io.puts '    · vault keys follow current module namespaces'
          PWN::Config::Migrate.relocate_vault(vault_opts.merge(io: io))
        },
        21 => lambda { |_root, io, vault_opts = {}|
          io.puts '    · retry vault namespace rewrite with the vault file path'
          PWN::Config::Migrate.relocate_vault(vault_opts.merge(io: io))
        },
        22 => lambda { |_root, io, vault_opts = {}|
          io.puts '    · drop deprecated vault keys and nest the rest on module paths'
          PWN::Config::Migrate.relocate_vault(vault_opts.merge(io: io))
        },
        23 => lambda { |_root, io, vault_opts = {}|
          io.puts '    · pwn.yaml runtime.repl.mesh.theme and runtime.repl.asm.theme'
          PWN::Config::Migrate.backfill_vault(vault_opts.merge(io: io))
        },
        24 => lambda { |_root, io, vault_opts = {}|
          io.puts '    · fold settings an earlier backfill left under a nested ai key back onto their paths'
          PWN::Config::Migrate.relocate_vault(vault_opts.merge(io: io))
          io.puts '    · pwn.yaml runtime.repl.mesh.theme local and peer sender colors'
          PWN::Config::Migrate.backfill_vault(vault_opts.merge(io: io))
        },
        25 => lambda { |_root, io, vault_opts = {}|
          io.puts '    · pwn.yaml ai.agent.skill_rag (TASK SKILLS retrieval: enabled, top_k, module_k, budget_bytes)'
          PWN::Config::Migrate.backfill_vault(vault_opts.merge(io: io))
        },
        26 => lambda { |_root, io, vault_opts = {}|
          io.puts '    · pwn.yaml ai.agent.history_tool_max_chars and ai.agent.reward_llm_timeout: the shipped 2000 / 12 become nil (auto from the engine window and measured latency)'
          PWN::Config::Migrate.relocate_vault(vault_opts.merge(io: io))
          PWN::Config::Migrate.backfill_vault(vault_opts.merge(io: io))
        },
        27 => lambda { |_root, io, vault_opts = {}|
          io.puts '    · pwn.yaml ai.agent.history_keep_tool_pairs: the shipped 6 becomes nil (auto from the engine window: 8 at 128k, 6 at 32k, 4 below 24k)'
          PWN::Config::Migrate.relocate_vault(vault_opts.merge(io: io))
          PWN::Config::Migrate.backfill_vault(vault_opts.merge(io: io))
        }
      }.freeze

      # ──────────────────────────────────────────────────────────────────
      # public api
      # ──────────────────────────────────────────────────────────────────

      # Supported Method Parameters::
      # schema = PWN::Config::Migrate.installed_schema
      #
      # → Integer schema number stamped in ~/.pwn/.schema (0 when absent).

      public_class_method def self.installed_schema
        return 0 unless File.file?(SCHEMA_FILE)

        JSON.parse(File.read(SCHEMA_FILE))['schema'].to_i
      rescue StandardError
        0
      end

      # Supported Method Parameters::
      # bool = PWN::Config::Migrate.needed?
      #
      # Cheap predicate for PWN::Config::Mgmt.refresh_env — schema stamp only,
      # no per-file probes, so it adds ~0 to launch time.

      public_class_method def self.needed?
        File.directory?(PWN_ROOT) && installed_schema < SCHEMA_VERSION
      rescue StandardError
        false
      end

      # Supported Method Parameters::
      # rows = PWN::Config::Migrate.status(pwn_env_path: 'optional - Selected configuration vault path')
      #
      # Per-file compatibility report — the machine-readable half of
      # `.check`.  Never writes.  Never raises (each verifier is rescued).

      public_class_method def self.status(opts = {})
        selected_vault = opts[:pwn_env_path] || vault_paths[:file]
        files = STATE_FILES.map do |rel, meta|
          path = meta[:kind] == :vault ? selected_vault : File.join(PWN_ROOT, rel)
          exists = meta[:kind] == :dir ? File.directory?(path) : File.file?(path)
          raw = exists && meta[:kind] != :dir ? safe_read(path: path) : nil
          v = verify_one(path: path, raw: raw, meta: meta)
          {
            rel: rel, path: path, owner: meta[:owner], kind: meta[:kind],
            exists: exists, size: exists ? File.size?(path) : nil,
            ok: v[:ok], why: v[:why], fix: meta[:fix]
          }
        end
        {
          root: PWN_ROOT,
          schema_installed: installed_schema,
          schema_current: SCHEMA_VERSION,
          pwn_version: (defined?(PWN::VERSION) ? PWN::VERSION : nil),
          needs_migration: needed?,
          files: files,
          incompatible: files.reject { |f| f[:ok] }
        }
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # PWN::Config::Migrate.check(
      #   io: 'optional - IO to write the report to (default $stdout)'
      # )
      #
      # Human-readable ~/.pwn state doctor.  Read-only.  Called from
      # PWN::Setup.check so `pwn setup` shows this alongside the
      # native-gem / toolchain report.

      public_class_method def self.check(opts = {})
        io = opts[:io] || $stdout
        st = status

        io.puts "~/.pwn state         schema #{st[:schema_installed]} → #{st[:schema_current]} " \
                "#{st[:needs_migration] ? "(#{WARN} — run `pwn setup --migrate`)" : "(#{OK})"}"
        st[:files].each do |f|
          mark = f[:ok] ? OK : BAD
          note = f[:ok] ? '' : "→ #{f[:why]}  [fix: #{f[:fix]}]"
          sz   = f[:exists] ? human_size(bytes: f[:size]) : '—'
          io.puts "  #{f[:rel].ljust(22)} #{mark}   #{sz.to_s.ljust(8)} #{f[:owner].to_s.ljust(30)} #{note}"
        end
        unless st[:incompatible].empty?
          io.puts
          io.puts "#{st[:incompatible].length} file(s) incompatible with pwn #{st[:pwn_version]} — " \
                  'run `pwn setup --migrate --fix` to autofix (a timestamped backup is taken first).'
        end
        st
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # report = PWN::Config::Migrate.run(
      #   fix:     'optional - also autofix incompatible files (default: schema-migrations only)',
      #   backup:  'optional - take timestamped backup of ~/.pwn first (default true)',
      #   dry_run: 'optional - report what WOULD happen, write nothing (default false)',
      #   key:     'optional - vault key   (default: read ~/.pwn/pwn.yaml.decryptor)',
      #   iv:      'optional - vault iv    (default: read ~/.pwn/pwn.yaml.decryptor)',
      #   io:      'optional - IO to write to (default $stdout)'
      # )
      #
      # 1. backup  2. schema migrations installed→current  3. per-file
      # autofix (when fix:true)  4. pwn.yaml key backfill (when fix:true
      # and decryptor available)  5. stamp .schema.

      public_class_method def self.run(opts = {})
        return PWN::Config::Backup.transaction(root: BACKUP_ROOT) { run(opts) } unless opts[:dry_run] || PWN::Config::Backup.active?

        fix     = opts[:fix] ? true : false
        dry_run = opts[:dry_run] ? true : false
        backup  = opts.fetch(:backup, true)
        io      = opts[:io] || $stdout

        FileUtils.mkdir_p(PWN_ROOT) unless dry_run
        before = status(pwn_env_path: opts[:pwn_env_path])
        io.puts "PWN::Config::Migrate — pwn #{before[:pwn_version]} · ~/.pwn schema " \
                "#{before[:schema_installed]} → #{before[:schema_current]}" \
                "#{'  (dry-run)' if dry_run}"

        vault_opts = { key: opts[:key], iv: opts[:iv], yubikey: opts[:yubikey], pwn_env_path: opts[:pwn_env_path], pwn_dec_path: opts[:pwn_dec_path] }
        drift = fix ? vault_drift(vault_opts) : nil
        changes = before[:schema_installed] < SCHEMA_VERSION ||
                  (fix && (!before[:incompatible].empty? || (drift && !drift[:missing].empty?)))
        bpath = nil
        if backup && changes && !dry_run && File.directory?(PWN_ROOT)
          bpath = backup!
          io.puts "  backup   : #{bpath}"
        end

        # ── ordered schema migrations ────────────────────────────────────
        applied = []
        ((before[:schema_installed] + 1)..SCHEMA_VERSION).each do |n|
          m = MIGRATIONS[n]
          next unless m

          io.puts "  migrate  : v#{n - 1} → v#{n}"
          unless dry_run
            m.arity == 2 ? m.call(PWN_ROOT, io) : m.call(PWN_ROOT, io, vault_opts)
          end
          applied << n
        end

        # ── per-file autofix ─────────────────────────────────────────────
        fixed = []
        if fix
          before[:incompatible].each do |f|
            io.puts "  fix      : #{f[:rel].ljust(22)} [#{f[:fix]}]  #{f[:why]}"
            next if dry_run

            fixed << f.merge(result: apply_fix(file: f))
          end

          # pwn.yaml key backfill runs even when the vault verifier passed —
          # "encrypted" ≠ "has every key this release added".
          vd = backfill_vault(vault_opts.merge(dry_run: dry_run, io: io))
          fixed << vd if vd && vd[:added].to_i.positive?
        end

        stamp! if !dry_run && changes

        after = status(pwn_env_path: opts[:pwn_env_path])
        io.puts
        io.puts "  result   : #{after[:incompatible].length} incompatible remaining " \
                "(was #{before[:incompatible].length}) · schema now #{after[:schema_installed]}"

        { backup: bpath, applied_migrations: applied, fixed: fixed,
          before: before, after: after, dry_run: dry_run }
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # drift = PWN::Config::Migrate.vault_drift(
      #   key: 'optional - vault key', iv: 'optional - vault iv'
      # )
      #
      # Deep-diff the user's decrypted pwn.yaml against the current
      # PWN::Config::Mgmt.env_template.  → { missing: [dotted.paths], user: {…} }
      # Returns nil when vault access is unavailable (never prompts).

      public_class_method def self.vault_drift(opts = {})
        paths = vault_paths(opts)
        yaml = paths[:file]
        return nil unless File.file?(yaml) && PWN::Vault.file_encrypted?(file: yaml)

        access = PWN::Vault.access_options(paths.merge(key: opts[:key], iv: opts[:iv], yubikey: opts[:yubikey]))
        user = PWN::Vault.dump(access.merge(file: yaml))
        PWN::Config::Mgmt.relocate_env!(document: user) if defined?(PWN::Config::Mgmt)
        tmpl = env_template
        { missing: missing_paths(tmpl: tmpl, user: user), user: user, template: tmpl }
      rescue StandardError
        nil
      end

      # Supported Method Parameters::
      # r = PWN::Config::Migrate.backfill_vault(
      #   key: 'optional', iv: 'optional', dry_run: false, io: $stdout
      # )
      #
      # Decrypt → deep-merge template UNDER user (never overwrites) →
      # re-encrypt with the SAME legacy key/iv or hardware selector. This fixes the
      # upgrade break: `NoMethodError: undefined method '[]' for nil` when
      # a release added `env[:ai][:new_engine][:…]` and the user's vault
      # predates it.

      public_class_method def self.backfill_vault(opts = {})
        io      = opts[:io] || $stdout
        dry_run = opts[:dry_run] ? true : false
        d = vault_drift(opts)
        unless d
          io.puts '  vault    : skipped (vault access unavailable — check YubiKey or legacy decryptor/key/IV)'
          return nil
        end
        if d[:missing].empty?
          io.puts "  vault    : #{OK} (no missing keys vs PWN::Config::Mgmt.env_template)"
          return { rel: 'pwn.yaml', added: 0, missing: [] }
        end

        io.puts "  vault    : #{WARN} #{d[:missing].length} missing key(s) — backfilling under user values"
        d[:missing].first(8).each { |p| io.puts "             + #{p}" }
        io.puts "             … (+#{d[:missing].length - 8} more)" if d[:missing].length > 8
        return { rel: 'pwn.yaml', added: d[:missing].length, missing: d[:missing], dry_run: true } if dry_run

        access = vault_paths(opts).merge(key: opts[:key], iv: opts[:iv], yubikey: opts[:yubikey])
        PWN::Vault.update(access) do |user|
          PWN::Config::Mgmt.relocate_env!(document: user) if defined?(PWN::Config::Mgmt)
          user.replace(deep_defaults(user: user, tmpl: d[:template]))
        end

        { rel: 'pwn.yaml', added: d[:missing].length, missing: d[:missing] }
      rescue StandardError => e
        # Backend errors may quote the vault contents. Report the type, not the message.
        io.puts "  vault    : #{BAD} could not backfill encrypted configuration (#{e.class})"
        nil
      end

      # Supported Method Parameters::
      # tmpl = PWN::Config::Migrate.env_template
      #
      # The canonical current-release pwn.yaml shape, WITHOUT the I/O
      # side-effects of PWN::Config::Mgmt.default_env.  Prefers
      # PWN::Config::Mgmt.env_template when that refactor is present.

      public_class_method def self.env_template
        return PWN::Config::Mgmt.env_template if PWN::Config::Mgmt.respond_to?(:env_template)

        # Fallback: intercept default_env's write path.  Never reached once
        # PWN::Config::Mgmt.env_template ships, but keeps Migrate self-sufficient.
        {}
      end

      # ──────────────────────────────────────────────────────────────────
      # internals
      # ──────────────────────────────────────────────────────────────────

      private_class_method def self.verify_one(opts = {})
        meta = opts[:meta]
        path = opts[:path]
        raw  = opts[:raw]
        # Nonexistent leaf files are fine — owners lazily seed on first
        # write.  A missing pwn.yaml IS a problem though (kind :vault).
        return { ok: true } if !File.exist?(path) && meta[:kind] != :vault

        # Raw parseability first (owners rescue → fallback so we'd never see it).
        case meta[:kind]
        when :json
          JSON.parse(raw.to_s) if raw
        when :yaml
          YAML.safe_load(raw.to_s, permitted_classes: [Symbol, Time, Date], aliases: true) if raw
        end

        v = meta[:verify]
        return jsonl_verify(path: path) if v == :jsonl

        v.call(path, raw)
      rescue JSON::ParserError, Psych::SyntaxError => e
        { ok: false, why: "unparsable #{meta[:kind]}: #{e.message[0, 60]}" }
      rescue StandardError => e
        { ok: false, why: "#{e.class}: #{e.message[0, 80]}" }
      end

      private_class_method def self.jsonl_verify(opts = {})
        path  = opts[:path]
        total = 0
        bad   = 0
        File.foreach(path) do |l|
          next if l.strip.empty?

          total += 1
          JSON.parse(l)
        rescue StandardError
          bad += 1
        end
        { ok: bad.zero?, why: bad.zero? ? nil : "#{bad}/#{total} lines unparsable" }
      end

      private_class_method def self.apply_fix(opts = {})
        f = opts[:file]
        case f[:fix]
        when :quarantine
          quarantine!(rel: f[:rel])
        when :jsonl
          strip_bad_jsonl!(rel: f[:rel])
        when :skills
          PWN::Config::Mgmt.migrate_legacy_skills
          PWN::Config::Mgmt.install_default_skills if PWN::Config::Mgmt.respond_to?(:install_default_skills)
        when :seed
          FileUtils.mkdir_p(File.join(PWN_ROOT, f[:rel])) if f[:kind] == :dir
          PWN::AI::Cron.install_defaults if f[:rel].start_with?('cron/') && defined?(PWN::AI::Cron)
          :seeded
        when :vault
          :deferred_to_backfill
        else
          :noop
        end
      rescue StandardError => e
        "#{e.class}: #{e.message}"
      end

      private_class_method def self.quarantine!(opts = {})
        src = File.join(PWN_ROOT, opts[:rel])
        return :absent unless File.exist?(src)

        dst = File.join(QUARANTINE_DIR, Time.now.utc.strftime('%Y%m%d_%H%M%S'))
        FileUtils.mkdir_p(dst)
        FileUtils.mv(src, File.join(dst, File.basename(opts[:rel])))
        "quarantined → #{dst}"
      end

      private_class_method def self.strip_bad_jsonl!(opts = {})
        path = File.join(PWN_ROOT, opts[:rel])
        return :absent unless File.file?(path)

        good = []
        bad  = 0
        File.foreach(path) do |l|
          next if l.strip.empty?

          JSON.parse(l)
          good << l
        rescue StandardError
          bad += 1
        end
        File.write(path, good.join)
        "dropped #{bad} bad line(s), kept #{good.length}"
      end

      # Supported Method Parameters::
      # PWN::Config::Migrate.prune_backups(dry_run: true)
      # Retention now runs only at shared producer admission, never separately.
      public_class_method def self.prune_backups(opts = {})
        { eligible: [], deleted: [], retained: [], incomplete: false,
          dry_run: opts.fetch(:dry_run, true), keep: PWN::Config::Backup::LIMIT,
          scope: 'global', retention: 'shared_producer_admission' }
      end

      private_class_method def self.backup_input_names
        (STATE_FILES.keys.map { |rel| rel.delete_suffix('/') } + %w[.schema pwn.yaml.decryptor]).uniq.reject { |rel| %w[sessions swarm].include?(rel.split('/').first) }
      end

      private_class_method def self.backup_inventory(opts = {})
        path = opts[:path]
        admission = opts[:admission]
        names = opts[:names]
        raise IOError, 'Unsafe backup directory' unless File.realpath(path) == path && File.directory?(path)

        rows = {}
        Find.find(path) do |file|
          next if file == path

          rel = file.delete_prefix("#{path}/")
          Find.prune if names && names.none? { |name| rel == name || rel.start_with?("#{name}/") || name.start_with?("#{rel}/") }
          stat = File.lstat(file)
          raise IOError, 'Unsafe backup entry' unless (stat.file? || stat.directory?) && stat.uid == Process.uid
          next if names && names.none? { |name| rel == name || rel.start_with?("#{name}/") }
          raise IOError, 'Backup work budget exhausted' if admission && !admission.call(bytes: stat.file? ? stat.size + 1 : 0)

          row = [stat.ftype, stat.mode, stat.uid, stat.gid]
          if stat.file?
            row += [stat.size, Digest::SHA256.file(file).hexdigest]
            after = File.lstat(file)
            raise IOError, 'Backup changed while hashing' unless [stat.ino, stat.size, stat.mtime, stat.ctime] == [after.ino, after.size, after.mtime, after.ctime]
          end
          rows[rel] = row
        end
        rows
      end

      private_class_method def self.backup!
        PWN::Config::Backup.transaction(root: BACKUP_ROOT) do
          dst = PWN::Config::Backup.directory(label: 'migration')
          names = backup_input_names
          inventory = backup_inventory(path: PWN_ROOT, names: names)
          names.each do |name|
            src = File.join(PWN_ROOT, name)
            next unless File.exist?(src)

            target = File.join(dst, name)
            FileUtils.mkdir_p(File.dirname(target), mode: 0o700)
            FileUtils.cp_r(src, target, preserve: true)
          end
          raise IOError, 'Migration input changed during backup' unless inventory == backup_inventory(path: PWN_ROOT, names: names)
          raise IOError, 'Backup verification failed' unless inventory == backup_inventory(path: dst, names: names)

          inventory.each do |name, row|
            File.open(File.join(dst, name), File::RDONLY, &:fsync) if row.first == 'file'
          end
          File.open(File.join(dst, '.snapshot-manifest.json'), File::WRONLY | File::CREAT | File::EXCL, 0o600) do |file|
            file.write(JSON.generate(version: 1, complete: true, scope: names.sort, files: inventory))
            file.flush
            file.fsync
          end
          File.open(dst, File::RDONLY, &:fsync)
          dst
        end
      end

      private_class_method def self.stamp!
        FileUtils.mkdir_p(PWN_ROOT)
        File.write(
          SCHEMA_FILE,
          JSON.pretty_generate(
            schema: SCHEMA_VERSION,
            pwn_version: (defined?(PWN::VERSION) ? PWN::VERSION : nil),
            at: Time.now.utc.iso8601
          )
        )
        SCHEMA_VERSION
      end

      # Operational failures (no key material, a refused write) are reported by class and
      # skipped: the loader relocates in memory and `--fix` retries the rewrite. Anything
      # else is a defect in the step and propagates, so a broken step is never stamped.
      public_class_method def self.relocate_vault(opts = {})
        io = opts[:io] || $stdout
        paths = vault_paths(opts)
        yaml = paths[:file]
        unless File.file?(yaml) && defined?(PWN::Vault) && PWN::Vault.file_encrypted?(file: yaml)
          io.puts '    · vault namespace rewrite skipped (no encrypted pwn.yaml)'
          return false
        end

        access = paths.merge(key: opts[:key], iv: opts[:iv], yubikey: opts[:yubikey])
        before = readable_vault(access: access, file: yaml)
        unless before
          io.puts '    · vault namespace rewrite skipped (vault access unavailable — check YubiKey or legacy decryptor/key/IV)'
          return false
        end

        after = Marshal.load(Marshal.dump(before))
        PWN::Config::Mgmt.relocate_env!(document: after)
        if Marshal.dump(after) == Marshal.dump(before)
          io.puts '    · vault namespaces already current'
          return false
        end

        PWN::Vault.update(access) do |user|
          PWN::Config::Mgmt.relocate_env!(document: user)
        end
        io.puts '    · moved legacy vault keys into current namespaces'
        true
      rescue IOError, SystemCallError, OpenSSL::OpenSSLError => e
        # Backend errors may quote the vault contents. Report the type, not the message.
        io.puts "    · vault namespace rewrite not saved (#{e.class}); `pwn setup --migrate --fix` retries"
        false
      end

      private_class_method def self.vault_paths(opts = {})
        driver = defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash) ? PWN::Config::Env[:driver_opts] : nil
        driver = {} unless driver.is_a?(Hash)
        file = opts[:pwn_env_path] || driver[:pwn_env_path] || File.join(PWN_ROOT, 'pwn.yaml')
        decryptor_file = opts[:pwn_dec_path] || driver[:pwn_dec_path] || "#{file}.decryptor"
        { file: file, decryptor_file: decryptor_file }
      end

      private_class_method def self.safe_read(opts = {})
        path = opts[:path]
        File.size(path) > 5_000_000 ? nil : File.read(path)
      rescue StandardError
        nil
      end

      private_class_method def self.human_size(opts = {})
        bytes = opts[:bytes]
        return '' if bytes.nil?

        u = %w[B K M G]
        i = 0
        n = bytes.to_f
        while n >= 1024 && i < u.length - 1
          n /= 1024
          i += 1
        end
        format('%<n>.4g%<u>s', n: n, u: u[i])
      end

      # template UNDER user — user values always win; template only fills
      # holes.  Arrays are treated as leaves (never element-merged).
      # The decrypted vault document, or nil when the access options cannot open it.
      private_class_method def self.readable_vault(opts = {})
        PWN::Vault.dump(PWN::Vault.access_options(opts[:access]).merge(file: opts[:file]))
      rescue ArgumentError, IOError, SystemCallError, OpenSSL::OpenSSLError, Psych::Exception
        nil
      end

      private_class_method def self.deep_defaults(opts = {})
        user = opts[:user]
        tmpl = opts[:tmpl]
        # Namespace moves are defined for the document root only. Applying them to a
        # nested mapping would move ai.memory under ai.ai and prompt_budget.memory under prompt_budget.ai.
        if opts[:prefix].to_s.empty? && user.is_a?(Hash) && tmpl.is_a?(Hash) && defined?(PWN::Config::Mgmt)
          user = Marshal.load(Marshal.dump(user))
          PWN::Config::Mgmt.relocate_env!(document: user, template: tmpl)
        end
        return user unless tmpl.is_a?(Hash)
        return tmpl unless user.is_a?(Hash)

        out = user.dup
        each_vault_default(opts) do |k, tv, dotted|
          uv = out.key?(k) ? out[k] : out[k.to_s]
          out[k] = if tv.is_a?(Hash)
                     deep_defaults(user: uv, tmpl: tv, prefix: dotted)
                   elsif uv.nil? && !out.key?(k) && !out.key?(k.to_s)
                     tv
                   else
                     uv
                   end
        end
        out
      end

      private_class_method def self.missing_paths(opts = {})
        tmpl   = opts[:tmpl]
        user   = opts[:user]
        out    = []
        return out unless tmpl.is_a?(Hash)

        each_vault_default(opts) do |k, tv, dotted|
          uv = nil
          if user.is_a?(Hash)
            uv = user[k]
            uv = user[k.to_s] if uv.nil?
          end
          if tv.is_a?(Hash)
            if uv.is_a?(Hash)
              out.concat(missing_paths(tmpl: tv, user: uv, prefix: dotted))
            else
              out << dotted
            end
          elsif !user.is_a?(Hash) || (!user.key?(k) && !user.key?(k.to_s))
            out << dotted
          end
        end
        out
      end

      private_class_method def self.each_vault_default(opts = {})
        user = opts[:user]
        prefix = opts[:prefix].to_s
        opts.fetch(:tmpl).each do |key, value|
          dotted = prefix.empty? ? key.to_s : "#{prefix}.#{key}"
          # A provider's OAuth setting can be a scalar instead of a mapping.
          # Never reinterpret an explicit choice as missing, even during --fix.
          if dotted.match?(/\Aai\.(?:providers\.)?[^.]+\.oauth\z/) && user.is_a?(Hash)
            user_key = user.key?(key) ? key : key.to_s
            next if user.key?(user_key) && !user[user_key].is_a?(Hash)
          end

          yield key, value, dotted
        end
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
          # Rewrite a stored vault onto the current module namespaces
          #{self}.relocate_vault(
            pwn_env_path: 'optional - Vault path; defaults to ~/.pwn/pwn.yaml',
            io: 'optional - IO for the one-line result',
            key: 'optional - vault key override',
            iv: 'optional - vault IV override',
            yubikey: 'optional - hardware selector; no sidecar'
          )

          # Run installed schema and return its result
          #{self}.installed_schema

          # Run needed and return its result
          #{self}.needed?

          # Run status and return its result
          #{self}.status(
            pwn_env_path: 'optional - Vault path; defaults to driver options then ~/.pwn/pwn.yaml'
          )

          # Human-readable ~/.pwn state doctor.  Read-only.  Called from
          #{self}.check(
            io: 'optional - IO to write the report to (default $stdout)'
          )

          # Run run and return its result
          #{self}.run(
            fix: 'optional - also autofix incompatible files (default: schema-migrations only)',
            backup: 'optional - take timestamped backup of ~/.pwn first (default true)',
            dry_run: 'optional - report what WOULD happen, write nothing (default false)',
            key: 'optional - vault key   (default: read ~/.pwn/pwn.yaml.decryptor)',
            iv: 'optional - vault iv    (default: read ~/.pwn/pwn.yaml.decryptor)',
            yubikey: 'optional - Hardware selector overrides: slot, serial, reader, device_path, connection, timeout',
            pwn_env_path: 'optional - Vault path; defaults to driver options then ~/.pwn/pwn.yaml',
            pwn_dec_path: 'optional - Legacy decryptor path; defaults to driver options then vault sidecar',
            io: 'optional - IO to write to (default $stdout)'
          )

          # Run vault drift and return its result
          #{self}.vault_drift(
            key: 'optional - Legacy vault key override',
            iv: 'optional - Legacy vault IV override',
            yubikey: 'optional - Hardware selector overrides: slot, serial, reader, device_path, connection, timeout',
            pwn_env_path: 'optional - Vault path; defaults to driver options then ~/.pwn/pwn.yaml',
            pwn_dec_path: 'optional - Legacy decryptor path; hardware vaults need no sidecar'
          )

          # Run backfill vault and return its result
          #{self}.backfill_vault(
            key: 'optional - Legacy vault key override',
            iv: 'optional - Legacy vault IV override',
            yubikey: 'optional - Hardware selector overrides: slot, serial, reader, device_path, connection, timeout',
            pwn_env_path: 'optional - Vault path; defaults to driver options then ~/.pwn/pwn.yaml',
            pwn_dec_path: 'optional - Legacy decryptor path; hardware vaults need no sidecar',
            io: 'optional - Report output; defaults to $stdout',
            dry_run: 'optional - Report missing keys without writing; defaults to false'
          )

          # Compatibility report; shared producer admission owns retention.
          #{self}.prune_backups(
            dry_run: 'optional - preview without writes, default true'
          )

          # Run env template and return its result
          #{self}.env_template

          # Print the AUTHOR(S) string for this module.
          #{self}.authors
        "
        constants.sort
      end
    end
  end
end
