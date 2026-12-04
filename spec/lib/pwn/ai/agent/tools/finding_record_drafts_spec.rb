# frozen_string_literal: true

require 'spec_helper'
require 'json'

# Regression for mission a9a066d4: five finding_record attempts over sixteen
# hours each died on the next single ArgumentError (affected_asset, poc,
# confidence, evidence, a nonexistent evidence path), nothing the model had
# supplied was kept, and finding_record op=query answered [] while the ledger
# counted the queries as recorded findings.
RSpec.describe 'finding_record contract gaps and drafts' do
  include_context 'pwn tmp sandbox'

  let(:handler) { PWN::AI::Agent::Registry.lookup(name: 'finding_record').handler }
  let(:evidence) { File.join(@tmp, 'evidence.txt').tap { |f| File.write(f, 'HTTP/1.1 200 OK — alice balance returned without auth') } }
  let(:first_attempt) do
    { title: 'Unauthenticated balance disclosure (BOLA)', cwe: 'CWE-639', cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
      cvss_score: 9.8, severity_justification: 'Any caller reads any account balance.', reproduction_steps: ['curl http://127.0.0.1/api/User/GetAvailableFunds?user=alice@example.com'],
      remediation: 'Enforce authorization on GetAvailableFunds.', engagement_id: 'securebank-pentest' }
  end

  before do
    PWN::AI::Agent::Registry.discover
    stub_const('PWN::Runtime::ArtifactRegistry::ROOT', File.join(@tmp, 'artifacts'))
  end

  it 'reports every gap at once, keeps the payload as a draft and records once the gaps are filled' do
    first = handler.call(first_attempt)
    expect(first[:success]).to be(false)
    expect(first[:code]).to eq('FINDING_INCOMPLETE')
    expect(first[:missing]).to include(:affected_asset, :poc, :confidence, :evidence)
    expect(first[:missing]).not_to include(:attack_chain_refs)
    expect(first[:invalid][:cvss_score]).to eq('must be 7.5 for CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N')
    expect(first[:invalid][:evidence]).to include('artifact_handles')
    expect(first[:kept]).to include(:title, :cwe, :severity_justification, :reproduction_steps)
    draft_id = first[:draft_id]
    expect(PWN::Triage::Findings.drafts(engagement_id: 'securebank-pentest').map { |d| d[:id] }).to eq([draft_id])

    query = handler.call(op: 'query', engagement_id: 'securebank-pentest')
    expect(query[:findings]).to eq([])
    expect(query[:drafts].first).to include(id: draft_id, title: 'Unauthenticated balance disclosure (BOLA)')
    expect(query[:drafts].first[:missing]).to include(:affected_asset)

    retry_args = { op: 'record', id: draft_id, affected_asset: 'http://127.0.0.1/api/User/GetAvailableFunds', poc: 'curl …', confidence: 0.9,
                   cvss_score: 7.5, evidence_paths: ['/home/claw/.pwn/engagements/securebank-pentest/evidence/probe.txt'] }
    second = handler.call(retry_args)
    expect(second[:code]).to eq('FINDING_INCOMPLETE')
    expect(second[:draft_id]).to eq(draft_id)
    expect(second[:missing]).to eq([])
    expect(second[:invalid].keys).to eq([:evidence_paths])
    expect(second[:invalid][:evidence_paths]).to include('probe.txt')

    third = handler.call(op: 'record', id: draft_id, evidence_paths: [evidence])
    expect(third[:id]).to be_a(String)
    expect(third[:claimed_severity]).to eq('high')
    expect(third[:affected_asset]).to eq('http://127.0.0.1/api/User/GetAvailableFunds')
    expect(PWN::Triage::Findings.drafts).to eq([])
    expect(handler.call(op: 'query', engagement_id: 'securebank-pentest')[:findings].length).to eq(1)
  end

  it 'names a malformed vector and keeps the one-field raises out of the path' do
    gaps = PWN::Triage::Findings.contract_gaps(first_attempt.merge(cvss_vector: 'CVSS:3.1/AV:N/AC:L', confidence: 1.7, reproduction_steps: []))
    expect(gaps[:invalid][:cvss_vector]).to include('complete CVSS 3.0/3.1 base vector')
    expect(gaps[:invalid][:confidence]).to eq('must be a number in 0..1')
    expect(gaps[:invalid][:reproduction_steps]).to include('nonempty Array')
    expect(gaps[:missing]).to include(:affected_asset, :poc, :evidence)
  end

  it 'feeds the PROGRESS ledger with drafts instead of counting queries as findings' do
    PWN::AI::Agent::Progress.reset!
    PWN::AI::Agent::Progress.begin!(request: 'pentest SecureBank and write /tmp/sb/report.pdf')
    PWN::AI::Agent::Progress.note!(name: 'finding_record', args: { op: 'query' }, result: '{"success":true,"result":{"findings":[],"drafts":[]}}')
    PWN::AI::Agent::Progress.note!(name: 'finding_record', args: first_attempt, result: JSON.generate(success: false, code: 'FINDING_INCOMPLETE', draft_id: 'd1', missing: %w[affected_asset evidence], invalid: { cvss_score: 'must be 7.5' }))
    ledger = PWN::AI::Agent::Progress.current
    expect(ledger[:findings]).to eq(0)
    expect(ledger[:drafts]).to eq('d1' => %w[affected_asset evidence cvss_score])
    12.times { PWN::AI::Agent::Progress.note!(name: 'shell', args: { command: 'true' }, result: '{"success":true}') }
    block = PWN::AI::Agent::Progress.block
    expect(block).to include('finding draft d1 kept, still missing: affected_asset, evidence, cvss_score')
    expect(block).to include("next: finish finding draft d1: finding_record(op: 'record', id: 'd1', affected_asset, evidence, cvss_score)")
    PWN::AI::Agent::Progress.note!(name: 'finding_record', args: { op: 'record', id: 'd1' }, result: '{"success":true,"result":{"id":"f1","claimed_severity":"high","draft":"d1"}}')
    expect(PWN::AI::Agent::Progress.current[:findings]).to eq(1)
    expect(PWN::AI::Agent::Progress.current[:drafts]).to eq({})
  ensure
    PWN::AI::Agent::Progress.reset!
  end
end
