# frozen_string_literal: true

require 'pwn/ai/agent/registry'
require 'pwn/ai/agent/progress'

# The model's own account of the mission, written onto the host-owned
# PROGRESS ledger so it survives history compaction and the end of the
# session: the strategy in force, milestones reached, facts learned and
# blockers open. The host checks a milestone's evidence against the effects
# it recorded itself (hosts reached, files written or deployed, processes
# acted on, endpoints requested); a milestone with no such evidence is kept
# as a claim and shown as one. Six hours of work with nothing but the last
# six tool results in view is what this replaces.

PWN::AI::Agent::Registry.register(
  name: 'progress_note',
  toolset: 'memory',
  schema: {
    name: 'progress_note',
    description: 'Record one line on the host-owned PROGRESS ledger that is shown back to you on every hop: ' \
                 'op "strategy" (the approach now in force), "milestone" (something reached, with evidence the ledger can check: ' \
                 'a host, path, pid, endpoint or URL you actually touched), "fact" (something learned that must not be rediscovered), ' \
                 '"blocker" (what stops progress; pass resolved:true to clear it). Use it when you decide, learn or finish something; ' \
                 'the ledger is otherwise built only from what your tool calls did.',
    parameters: {
      type: 'object',
      properties: {
        op: { type: 'string', enum: %w[strategy milestone fact blocker], description: 'Kind of row.' },
        text: { type: 'string', description: 'One sentence, at most 240 characters.' },
        evidence: { type: 'string', description: 'Milestone only: a host, path, pid, endpoint or URL this request already reached or wrote.' },
        resolved: { type: 'boolean', description: 'Blocker only: true clears the blocker with the same text.' }
      },
      required: %w[op text]
    }
  },
  check: -> { defined?(PWN::AI::Agent::Progress) },
  handler: lambda { |args|
    rows = PWN::AI::Agent::Progress.note_meaning!(
      op: args[:op] || args['op'],
      text: args[:text] || args['text'],
      evidence: args[:evidence] || args['evidence'],
      resolved: args[:resolved].nil? ? args['resolved'] : args[:resolved]
    )
    raise ArgumentError, 'no mission ledger is active on this thread' if rows.nil?

    last = rows[:milestones].last
    {
      strategy: rows[:strategy]&.dig(:text),
      milestones: rows[:milestones].map { |row| row[:claim] ? "#{row[:text]} (claimed: evidence #{row[:evidence].inspect} is not on the ledger)" : row[:text] },
      facts: rows[:facts],
      blockers: rows[:blockers],
      note: (last && last[:claim] && (args[:op] || args['op']).to_s == 'milestone' ? 'A milestone counts once its evidence names a host, file, process or endpoint this request touched.' : nil)
    }.compact
  }
)
