# frozen_string_literal: true

require 'pwn/ai/agent/registry'
require 'pwn/ai/agent/learning/learning'
require 'pwn/ai/agent/metrics'

# Expose the self-improvement engine to the model so it can actively
# participate in the learning loop: log outcomes, trigger reflection,
# promote successful workflows into reusable skills, and inspect its own
# effectiveness metrics.

PWN::AI::Agent::Registry.register(
  name: 'learning_note_outcome',
  toolset: 'learning',
  schema: {
    name: 'learning_note_outcome',
    description: 'Record an unverified, self-reported note about a task attempt. ' \
                 'Preserves the claimed result for later review, but does not ' \
                 'count as verified success or train future approaches.',
    parameters: {
      type: 'object',
      properties: {
        task: { type: 'string', description: 'Short description of what was attempted.' },
        success: { type: 'boolean', description: 'Did the attempt achieve its goal?' },
        details: { type: 'string', description: 'Evidence, error text, or notes.' },
        tags: { type: 'array', items: { type: 'string' } }
      },
      required: %w[task success]
    }
  },
  check: -> { defined?(PWN::AI::Agent::Learning::Learning) },
  handler: lambda { |args|
    PWN::AI::Agent::Learning::Learning.note_outcome(
      task: args[:task],
      outcome: { score: nil, source: :self_report, confidence: 0.0, reported_success: args[:success] },
      details: "Self-reported claim (unverified): reported_success=#{args[:success]}. #{args[:details]}",
      tags: args[:tags]
    )
  }
)

PWN::AI::Agent::Registry.register(
  name: 'learning_reflect',
  toolset: 'learning',
  schema: {
    name: 'learning_reflect',
    description: 'Analyse a completed session transcript and persist up to ' \
                 '5 durable lessons into PWN::AI::Memory. Uses LLM introspection ' \
                 'when enabled, otherwise a heuristic extractor.',
    parameters: {
      type: 'object',
      properties: {
        session_id: { type: 'string', description: 'PWN::AI::Sessions id to analyse.' },
        dry_run: { type: 'boolean', default: false }
      },
      required: %w[session_id]
    }
  },
  check: -> { defined?(PWN::AI::Agent::Learning::Learning) },
  handler: lambda { |args|
    PWN::AI::Agent::Learning::Learning.reflect(
      session_id: args[:session_id],
      dry_run: args[:dry_run]
    )
  }
)

PWN::AI::Agent::Registry.register(
  name: 'learning_distill_skill',
  toolset: 'learning',
  schema: {
    name: 'learning_distill_skill',
    description: 'Promote a successful workflow into a reusable skill under ' \
                 '~/.pwn/skills so it appears in every future system prompt.',
    parameters: {
      type: 'object',
      properties: {
        name: { type: 'string', description: 'snake_case skill name.' },
        session_id: { type: 'string', description: 'Session to mine for the procedure.' },
        content: { type: 'string', description: 'Explicit markdown body (overrides session mining).' },
        references: { type: 'array', items: { type: 'string' }, description: 'Optional URLs / CWE / CVE / ATT&CK / NIST references.' }
      },
      required: %w[name]
    }
  },
  check: -> { defined?(PWN::AI::Agent::Learning::Learning) },
  handler: lambda { |args|
    PWN::AI::Agent::Learning::Learning.distill_skill(
      name: args[:name],
      session_id: args[:session_id],
      content: args[:content],
      references: args[:references]
    )
  }
)

PWN::AI::Agent::Registry.register(
  name: 'learning_stats',
  toolset: 'learning',
  schema: {
    name: 'learning_stats',
    description: 'Return self-effectiveness metrics: outcome success rate, ' \
                 'skills known, memory size, and per-tool telemetry.',
    parameters: { type: 'object', properties: {}, required: [] }
  },
  check: -> { defined?(PWN::AI::Agent::Learning::Learning) },
  handler: lambda { |_args|
    PWN::AI::Agent::Learning::Learning.stats.merge(
      tool_metrics: PWN::AI::Agent::Metrics.summary(limit: 10)
    )
  }
)

PWN::AI::Agent::Registry.register(
  name: 'learning_outcomes',
  toolset: 'learning',
  schema: {
    name: 'learning_outcomes',
    description: 'Query recorded task outcomes from ~/.pwn/learning.jsonl ' \
                 '(the read-side of learning_note_outcome). Filter by ' \
                 'success and/or tag substring; returns newest-first.',
    parameters: {
      type: 'object',
      properties: {
        limit: { type: 'integer', default: 50, description: 'Max entries returned newest-first.' },
        success: { type: 'boolean', description: 'Filter: only successes (true) or only failures (false). Omit for both.' },
        tag: { type: 'string', description: 'Filter: substring match against outcome tags.' }
      },
      required: []
    }
  },
  check: -> { defined?(PWN::AI::Agent::Learning::Learning) },
  handler: lambda { |args|
    o = { limit: args[:limit] || 50 }
    o[:success] = args[:success] if args.key?(:success)
    o[:tag]     = args[:tag]     if args.key?(:tag)
    PWN::AI::Agent::Learning::Learning.outcomes(o)
  }
)

PWN::AI::Agent::Registry.register(
  name: 'learning_consolidate',
  toolset: 'learning',
  schema: {
    name: 'learning_consolidate',
    description: 'Deduplicate near-identical PWN::AI::Memory lesson entries and ' \
                 'prune the oldest ones once max_entries is exceeded, so the ' \
                 'injected MEMORY block in every system prompt stays ' \
                 'high-signal. Returns { removed:, remaining: }.',
    parameters: {
      type: 'object',
      properties: {
        max_entries: { type: 'integer', default: 200, description: 'Hard cap on PWN::AI::Memory size after consolidation.' }
      },
      required: []
    }
  },
  check: -> { defined?(PWN::AI::Agent::Learning::Learning) },
  handler: lambda { |args|
    PWN::AI::Agent::Learning::Learning.consolidate(max_entries: args[:max_entries])
  }
)

PWN::AI::Agent::Registry.register(
  name: 'learning_reset',
  toolset: 'learning',
  schema: {
    name: 'learning_reset',
    description: 'Wipe ~/.pwn/learning.jsonl (all recorded task outcomes and ' \
                 'their success_rate). Use for a clean slate after major ' \
                 'refactors or when dev-experiment noise has polluted the ' \
                 'outcome history. IRREVERSIBLE — must pass confirm:true.',
    parameters: {
      type: 'object',
      properties: {
        confirm: { type: 'boolean', description: 'Must be true to actually reset.' }
      },
      required: %w[confirm]
    }
  },
  check: -> { defined?(PWN::AI::Agent::Learning::Learning) },
  handler: lambda { |args|
    raise ArgumentError, 'refusing to reset learning without confirm:true' unless args[:confirm] == true

    before = PWN::AI::Agent::Learning::Learning.outcomes(limit: 100_000).length
    PWN::AI::Agent::Learning::Learning.reset
    { reset: true, outcomes_cleared: before, file: PWN::AI::Agent::Learning::Learning::LEARNING_FILE }
  }
)

PWN::AI::Agent::Registry.register(
  name: 'learning_auto_introspect_toggle',
  toolset: 'learning',
  schema: {
    name: 'learning_auto_introspect_toggle',
    description: 'Enable/disable end-of-run auto-reflection ' \
                 '(PWN::Config::Env[:ai][:agent][:auto_introspect]). When enabled, ' \
                 'Loop.run calls Learning::Learning.auto_introspect on the session after ' \
                 'every final answer. Disable during noisy fuzzing loops; ' \
                 're-enable for the summary turn. Omit `enabled` to just ' \
                 'read the current state.',
    parameters: {
      type: 'object',
      properties: {
        enabled: { type: 'boolean', description: 'Desired state. Omit to only query.' }
      },
      required: []
    }
  },
  check: -> { defined?(PWN::Config::Env) && PWN::Config::Env.is_a?(Hash) },
  handler: lambda { |args|
    ai = PWN::Config::Env[:ai]
    raise 'PWN::Config::Env[:ai] is unavailable or immutable' unless ai.is_a?(Hash) && !ai.frozen?

    ai[:agent] = (ai[:agent] || {}).dup if ai[:agent].nil? || ai[:agent].frozen?
    prev = ai[:agent][:auto_introspect] ? true : false
    ai[:agent][:auto_introspect] = (args[:enabled] ? true : false) if args.key?(:enabled)
    { previous: prev, current: ai[:agent][:auto_introspect] ? true : false }
  }
)

PWN::AI::Agent::Registry.register(
  name: 'learning_gc_stores',
  toolset: 'learning',
  schema: {
    name: 'learning_gc_stores',
    description: 'Lean-keep ~/.pwn RL stores (memory, learning.jsonl, mistakes.json, ' \
                 'sessions/) without dropping gold outcomes, open mistakes, prefs/SOPs, ' \
                 'or reference-pinned session transcripts. dry_run:true plans only. ' \
                 'operation:evidence_plan audits immutable evidence migration; evidence_apply writes it, ' \
                 'evidence_rollback restores an unchanged ledger before session cleanup. None deletes sessions.',
    parameters: {
      type: 'object',
      properties: {
        dry_run: { type: 'boolean', default: false, description: 'Report only; do not rewrite.' },
        operation: { type: 'string', enum: %w[gc evidence_plan evidence_apply evidence_rollback], default: 'gc' },
        migration: { type: 'string', description: 'SHA-256 migration ID for evidence_rollback.' }
      },
      required: []
    }
  },
  check: -> { defined?(PWN::AI::Agent::Learning::Learning) && PWN::AI::Agent::Learning::Learning.respond_to?(:gc_stores!) },
  handler: lambda { |args|
    case args[:operation].to_s
    when 'evidence_plan'
      next PWN::AI::Agent::Learning::Learning.migrate_evidence(dry_run: true)
    when 'evidence_apply'
      next PWN::AI::Agent::Learning::Learning.migrate_evidence(dry_run: args[:dry_run] == true)
    when 'evidence_rollback'
      raise ArgumentError, 'Use evidence_plan for read-only inspection' if args[:dry_run]

      next PWN::AI::Agent::Learning::Learning.rollback_evidence(migration: args[:migration])
    when '', 'gc'
      next PWN::AI::Agent::Learning::Learning.gc_stores!(dry_run: args[:dry_run] ? true : false)
    else
      raise ArgumentError, 'Unknown learning maintenance operation'
    end
  }
)
