# frozen_string_literal: true

require 'pwn/ai/agent/registry'
require 'time'

PWN::AI::Agent::Registry.register(
  name: 'finding_record',
  toolset: 'pwn',
  schema: {
    name: 'finding_record',
    description: 'Record a finding with CVSS 3.x, severity justification, ordered reproduction steps, and evidence paths or artifact handles (pcap, screenshot, crash, PoC). Export embeds hash-verified evidence. Hashes are not execution proof.',
    parameters: {
      type: 'object',
      properties: {
        title: { type: 'string' },
        cwe: { type: 'string', pattern: '^CWE-[1-9][0-9]*$' },
        cvss_vector: { type: 'string' },
        cvss_score: { type: 'number', minimum: 0, maximum: 10 },
        affected_asset: { type: 'string' },
        evidence_paths: { type: 'array', minItems: 1, items: { type: 'string' } },
        artifact_handles: {
          type: 'array', minItems: 1,
          items: {
            anyOf: [
              { type: 'string', minLength: 1 },
              { type: 'object', required: %w[handle], additionalProperties: false,
                properties: { handle: { type: 'string', minLength: 1 }, kind: { type: 'string', enum: %w[pcap screenshot crash poc evidence] },
                              label: { type: 'string', minLength: 1 }, sha256: { type: 'string', pattern: '^[0-9a-f]{64}$' } } }
            ]
          }
        },
        severity_justification: { type: 'string', minLength: 1, description: 'Explain demonstrated impact and why it supports the chosen CVSS metrics; do not claim untested escalation.' },
        reproduction_steps: { type: 'array', minItems: 1, items: { type: 'string', minLength: 1 }, description: 'Ordered setup, PoC commands and expected observations for independent reproduction.' },
        attack_chain_refs: { type: 'array', items: { type: 'string' } },
        enables: { type: 'array', uniqueItems: true, items: { type: 'string', minLength: 1 }, description: 'Outgoing finding IDs this finding enables, within the same engagement. Use op=link to update an existing finding.' },
        remediation: { type: 'string' },
        confidence: { type: 'number', minimum: 0, maximum: 1 },
        dir_path: { type: 'string' },
        report_name: { type: 'string' },
        severity: { type: 'string' },
        host: { type: 'string' },
        evidence: { type: 'string' },
        poc: { type: 'string' },
        poc_artifacts: { type: 'array', items: { type: 'string' } },
        session_id: { type: 'string' },
        op: { type: 'string', enum: %w[query export chain record link verify retest chain_impact gaps] },
        id: { type: 'string', minLength: 1 },
        parent_id: { type: 'string' },
        engagement_id: { type: 'string' },
        kind: { type: 'string', enum: %w[http script] },
        impact: { type: 'string' },
        request_path: { type: 'string' },
        response_path: { type: 'string' },
        execution_log: { type: 'string' },
        ids: { type: 'array', uniqueItems: true, items: { type: 'string' }, description: 'Ordered source-to-impact finding IDs for chain_impact.' },
        combined_impact_path: { type: 'string' },
        escalate: { type: 'boolean' },
        combined_severity: { type: 'string' }
      },
      required: %w[],
      anyOf: [
        { properties: { op: { enum: %w[query export gaps] } }, required: %w[op] },
        { properties: { op: { enum: %w[verify retest] } }, required: %w[op id kind impact],
          anyOf: [{ required: %w[request_path response_path] }, { required: %w[execution_log] }] },
        { properties: { op: { enum: %w[chain_impact] } }, required: %w[op ids combined_impact_path] },
        { properties: { op: { enum: %w[link] } }, required: %w[op id enables] },
        { properties: { op: { enum: %w[record chain] } }, required: %w[title cwe cvss_vector cvss_score affected_asset poc attack_chain_refs remediation confidence severity_justification reproduction_steps],
          anyOf: [{ required: %w[evidence_paths] }, { required: %w[artifact_handles] }] }
      ]
    }
  },
  handler: lambda { |args|
    args = args.transform_keys(&:to_sym)
    op = (args[:op] || 'record').to_s
    if %w[record chain].include?(op)
      # A draft id merges the earlier payload under the new fields, so a retry
      # only has to supply what was reported missing.
      draft = PWN::Triage::Findings.draft_load(id: args[:id])
      args = draft[:fields].merge(args.except(:id)) if draft
      args[:attack_chain_refs] = [] unless args.key?(:attack_chain_refs)
      gaps = PWN::Triage::Findings.contract_gaps(args)
      if gaps[:missing].any? || gaps[:invalid].any?
        kept = PWN::Triage::Findings.draft_save(args.merge(id: draft ? draft[:id] : nil))
        next {
          success: false,
          code: 'FINDING_INCOMPLETE',
          draft_id: kept[:id],
          missing: gaps[:missing],
          invalid: gaps[:invalid],
          kept: kept[:fields].keys,
          next: "call finding_record again with op=#{op}, id=#{kept[:id]} and only the missing or corrected fields; the draft is kept until it records"
        }
      end
    end
    case op
    when 'query'
      { findings: PWN::Triage::Findings.query(args), drafts: PWN::Triage::Findings.drafts(args.slice(:engagement_id)) }
    when 'chain'
      parent = args[:parent_id].to_s
      raise ArgumentError, 'parent_id is required' if parent.empty?

      row = PWN::Triage::Findings.record_structured(args.merge(attack_chain_refs: (Array(args[:attack_chain_refs]) + [parent]).uniq))
      PWN::Triage::Findings.draft_delete(id: draft[:id]) if draft
      row
    when 'export'
      PWN::Triage::Findings.render(args)
    when 'verify'
      PWN::Triage::Findings.verify(args)
    when 'retest'
      PWN::Triage::Findings.retest(args)
    when 'chain_impact'
      PWN::Triage::Findings.chain_impact(args)
    when 'link'
      PWN::Triage::Findings.link(args)
    when 'gaps'
      PWN::Triage::Findings.issue_work_gaps(args)
    when 'record'
      row = PWN::Triage::Findings.record_structured(args)
      PWN::Triage::Findings.draft_delete(id: draft[:id]) if draft
      row
    else
      raise ArgumentError, "unknown finding operation: #{op}"
    end
  }
)
PWN::AI::Agent::Registry.register(
  name: 'finding_report',
  toolset: 'pwn',
  schema: {
    name: 'finding_report',
    description: 'List recorded findings from ~/.pwn/findings.jsonl (format list, the default), or write the engagement report deliverable as md, html, json, or pdf through PWN::Reports::Engagement.render. Pass path when the request names the report file (absolute path; parent directories are created; the file is written exactly there), otherwise dir_path and report_name. A rendered report returns path, format, bytes, sha256, the engagement, the findings count and how many of those findings a PoC run reproduced (reproduced / unverified), so the write and the evidence behind it can be verified.',
    parameters: {
      type: 'object',
      properties: {
        format: { type: 'string', enum: %w[list md html json pdf], description: 'list returns the finding rows (default). md, html, json, or pdf writes one report file. When path is given without format, the format is inferred from the path extension.' },
        path: { type: 'string', description: 'Absolute output file for the rendered report, for example /tmp/engagement/report.pdf. A relative or empty path is rejected. Its extension must agree with format.' },
        dir_path: { type: 'string', description: 'Output directory used when path is omitted (defaults to ~/.pwn/exports).' },
        report_name: { type: 'string', description: 'Output basename without extension used when path is omitted (defaults to engagement-<engagement>).' },
        engagement: { type: 'string', description: 'Engagement name whose findings are reported or listed (defaults to default, which also covers findings recorded without an engagement_id).' }
      },
      required: %w[]
    }
  },
  handler: lambda { |args|
    args = (args || {}).transform_keys(&:to_sym)
    format = args[:format].to_s.strip
    format = 'list' if format.empty? && args[:path].nil?
    # The engagement this request opened is the one being reported on; the
    # 'default' bucket only applies when no engagement is active.
    args[:engagement] = PWN::Engagement.current_name if args[:engagement].to_s.empty? && PWN::Engagement.current_name
    if format == 'list'
      args[:engagement].to_s.empty? ? PWN::Triage::Findings.report : PWN::Reports::Engagement.findings(engagement: args[:engagement])
    else
      options = args.slice(:path, :dir_path, :report_name, :engagement)
      options[:format] = format unless format.empty?
      rows = PWN::Reports::Engagement.findings(engagement: args[:engagement])
      count = rows.length
      if count.zero?
        # An empty report over a store that holds findings elsewhere would
        # overwrite the deliverable with nothing: say where the findings are,
        # and whether this request recorded them or an earlier one did. Rows
        # from an earlier request are claims until a PoC runs again.
        others = PWN::Triage::Findings.report.reject { |row| (row[:engagement_id] || row['engagement_id']).to_s == args[:engagement].to_s }
        elsewhere = others.group_by { |row| (row[:engagement_id] || row['engagement_id']).to_s }
                          .transform_keys { |key| key.empty? ? 'default' : key }.transform_values(&:length)
        if elsewhere.any?
          started = PWN::AI::Agent::Progress.current&.dig(:started_at) if defined?(PWN::AI::Agent::Progress)
          since_start = lambda do |row|
            next true if started.nil?

            Time.iso8601((row[:at] || row['at']).to_s) >= started
          rescue ArgumentError
            false
          end
          current = others.select(&since_start)
                          .group_by { |row| (row[:engagement_id] || row['engagement_id']).to_s }
                          .transform_keys { |key| key.empty? ? 'default' : key }.transform_values(&:length)
          largest = (current.any? ? current : elsewhere).max_by { |_, n| n }.first
          verified = others.count { |row| %w[reproduced still_open].include?((row[:verification_status] || row['verification_status']).to_s) }
          hint = if current.any?
                   "call finding_report again with engagement: '#{largest}' (or record findings under the active engagement first)"
                 else
                   "the #{elsewhere.values.sum} findings held elsewhere were recorded before this request (#{verified} verified): record what this request confirmed under the active engagement, or verify those rows with finding_record(op: 'verify') before reporting them with engagement: '#{largest}'"
                 end
          next {
            success: false,
            code: 'REPORT_EMPTY',
            error: "no findings recorded under engagement '#{args[:engagement] || 'default'}'; nothing was written to #{options[:path] || options[:dir_path] || 'the export directory'}",
            findings_by_engagement: elsewhere,
            recorded_this_request: current,
            next: hint
          }
        end
      end
      reproduced = rows.count { |row| %w[reproduced still_open].include?((row[:verification_status] || row['verification_status']).to_s) }
      PWN::Reports::Engagement.render(options).merge(findings: count, engagement: (args[:engagement] || 'default').to_s, reproduced: reproduced, unverified: count - reproduced)
    end
  }
)
PWN::AI::Agent::Registry.register(
  name: 'chain_score',
  toolset: 'pwn',
  schema: {
    name: 'chain_score',
    description: 'Recompute combined severity when findings are chained (e.g. SSRF + metadata).',
    parameters: {
      type: 'object',
      properties: {
        ids: { type: 'array', items: { type: 'string' } },
        chain_refs: { type: 'array', items: { type: 'string' } }
      }
    }
  },
  handler: lambda { |args|
    PWN::Triage::Findings.chain_score(ids: args[:ids] || args['ids'], chain_refs: args[:chain_refs] || args['chain_refs'])
  }
)
