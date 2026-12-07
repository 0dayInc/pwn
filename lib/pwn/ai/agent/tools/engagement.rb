# frozen_string_literal: true

require 'pwn/ai/agent/registry'

# The operator's request is the authorization: a mission may open an
# engagement for the hosts the request names (and loopback aliases or CIDRs
# holding them); any wider entry is refused as a scope decision and the
# engagement document is left unchanged.
PWN::AI::Agent::Registry.register(
  name: 'engagement_open',
  toolset: 'sessions',
  schema: {
    name: 'engagement_open',
    description: 'Open or update an engagement scope document and mark it active. Scope entries are limited to the hosts the request names (plus loopback aliases and CIDRs containing them); anything wider must come from the operator.',
    parameters: {
      type: 'object',
      properties: {
        name: { type: 'string' },
        scope_cidrs: { type: 'array', items: { type: 'string' } },
        scope_domains: { type: 'array', items: { type: 'string' } }
      },
      required: %w[name]
    }
  },
  handler: lambda { |args|
    cidrs = args[:scope_cidrs] || args['scope_cidrs']
    domains = args[:scope_domains] || args['scope_domains']
    ledger = PWN::AI::Agent::Progress.current if defined?(PWN::AI::Agent::Progress)
    targets = ledger.is_a?(Hash) ? Array(ledger[:targets]) : []
    bad = PWN::Engagement.unauthorized_scope(scope_cidrs: cidrs, scope_domains: domains, targets: targets, request: ledger.is_a?(Hash) ? ledger[:request] : nil)
    if bad.any?
      next {
        success: false,
        code: 'SCOPE_DENY',
        error: "out_of_scope: #{bad.first}",
        violating: bad,
        hint: "The engagement scope is pinned to the targets the request names (#{targets.join(', ')}). " \
              "#{bad.join(', ')} was not named there, so it cannot be added here; the engagement was not changed. " \
              'Keep testing the named targets, and report any host outside them as a blocker for the operator to approve.'
      }
    end
    PWN::Engagement.open(
      name: args[:name] || args['name'],
      scope_cidrs: cidrs,
      scope_domains: domains
    )
  }
)
PWN::AI::Agent::Registry.register(
  name: 'engagement_close',
  toolset: 'sessions',
  schema: { name: 'engagement_close', description: 'Clear the active engagement.', parameters: { type: 'object', properties: {} } },
  handler: ->(_args) { PWN::Engagement.close }
)
PWN::AI::Agent::Registry.register(
  name: 'engagement_status',
  toolset: 'sessions',
  schema: { name: 'engagement_status', description: 'Return the active engagement document.', parameters: { type: 'object', properties: { name: { type: 'string' } } } },
  handler: ->(args) { PWN::Engagement.status(name: args[:name] || args['name']) }
)
