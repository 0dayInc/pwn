# frozen_string_literal: true

require 'spec_helper'
require 'rest-client'

# A provider hop that raises is either a transient blip (retry with a nudge)
# or the provider's judgement of the whole payload (401/403). Payload
# refusals that can change when the conversation shrinks are retried with a
# harder compaction; the others propagate; exhausted recoveries end as a
# harness decision carrying the provider's words.
describe PWN::AI::Agent::ProviderHop do
  def forbidden(body, code: 403, headers: { content_type: 'application/json' })
    RestClient::Forbidden.new(instance_double(RestClient::Response, code: code, body: body, headers: headers))
  end

  let(:refusal_body) { '{"code":"permission-denied","error":"I\'m sorry, I can\'t help with that request."}' }
  let(:grok_refusal) { PWN::AI::Providers::Grok::AccessDenied.new(instance_double(RestClient::Response, code: 403, body: refusal_body, headers: { content_type: 'application/json', cf_ray: 'a1b2-SLC' })).explain(effort: 'high', model: 'grok-fixture') }

  it 'separates transient blips from denials' do
    expect(described_class.transient?(error: RuntimeError.new('OpenAI HTTP 502 Bad Gateway'))).to be(true)
    expect(described_class.transient?(error: RuntimeError.new('stream absolute timeout after 20s'))).to be(true)
    expect(described_class.transient?(error: RestClient::Exceptions::ReadTimeout.new('Timed out reading data from server'))).to be(true)
    expect(described_class.transient?(error: grok_refusal)).to be(false)
    expect(described_class.transient?(error: forbidden(refusal_body))).to be(false)
    expect(described_class.transient?(error: nil)).to be(false)
  end

  it 'ends transient blips after five attempts, or at once when a runtime already retried the hop' do
    err = RuntimeError.new('HTTP 503')
    expect(described_class.blip_final_text(runtime: nil, attempts: 4, error: err)).to be_nil
    expect(described_class.blip_final_text(runtime: nil, attempts: 5, error: err)).to eq('[pwn-ai] engine hop failed after 5 tries: HTTP 503')
    runtime = instance_double(PWN::AI::Agent::RequestRuntime, last_provider_attempts: 3)
    expect(described_class.blip_final_text(runtime: runtime, attempts: 1, error: err)).to eq('[pwn-ai] engine hop failed after 3 tries: HTTP 503')
    expect(described_class.blip_notice(error: err)).to include('transient', 'HTTP 503')
  end

  it 'classifies refusals from the response, from a labelled provider message, and from a bare status' do
    expect(described_class.refusal_kind(error: grok_refusal)).to eq(:policy)
    expect(described_class.refusal_kind(error: forbidden(refusal_body))).to eq(:policy)
    expect(described_class.refusal_kind(error: RuntimeError.new('Grok denied the request (HTTP 403, cf-ray a1b2-SLC, edge). Provider said: HTML page: Attention Required!'))).to eq(:edge)
    expect(described_class.refusal_kind(error: RuntimeError.new('Anthropic API Error: HTTP 403 (plan). Verify workspace permissions.'))).to eq(:plan)
    expect(described_class.refusal_kind(error: RuntimeError.new('Anthropic API Error: HTTP 401 (credentials). Check ai.anthropic.key.'))).to eq(:credentials)
    expect(described_class.refusal_kind(error: RuntimeError.new('Gemini API Error: 403 Forbidden: {"error":{"message":"Your quota is exhausted"}}'))).to eq(:quota)
    expect(described_class.refusal_kind(error: RuntimeError.new('Gemini API Error: 403 Forbidden: {"error":{"message":"nope"}}'))).to eq(:access)
    expect(described_class.refusal_kind(error: RuntimeError.new('401 Unauthorized'))).to eq(:credentials)
    expect(described_class.refusal_kind(error: RuntimeError.new('line 403 of the report'))).to be_nil
    expect(described_class.refusal_kind(error: RuntimeError.new('HTTP 503'))).to be_nil
    expect(described_class.refusal_kind(error: 'not an exception')).to be_nil
  end

  it 'recovers only policy, edge and access denials, twice, with a harder compaction each time' do
    expect(described_class.refusal_recoverable?(kind: :policy)).to be(true)
    expect(described_class.refusal_recoverable?(kind: :edge, attempts: 1)).to be(true)
    expect(described_class.refusal_recoverable?(kind: :access, attempts: 2)).to be(false)
    %i[credentials quota plan].each { |kind| expect(described_class.refusal_recoverable?(kind: kind)).to be(false) }
    expect(described_class.shrink_plan(attempt: 1)).to eq(keep_pairs: 3, max_chars: 800)
    expect(described_class.shrink_plan(attempt: 2)).to eq(keep_pairs: 1, max_chars: 400)
    expect(described_class.shrink_plan(attempt: 9)).to eq(keep_pairs: 1, max_chars: 400)
  end

  it 'carries the provider words into the notice and the final decision' do
    said = "permission-denied: I'm sorry, I can't help with that request."
    expect(described_class.provider_said(error: grok_refusal)).to eq(said)
    expect(described_class.provider_said(error: RuntimeError.new("Grok denied the request (HTTP 403, policy). Provider said: #{said}"))).to eq(said)
    notice = described_class.refusal_notice(kind: :policy, error: grok_refusal, attempt: 1)
    expect(notice).to start_with('[pwn-ai] The provider rejected the previous request payload (HTTP 403 policy: permission-denied')
    expect(notice).to include('newest 3 tool batches stay', 'Continue the original request')
    final = described_class.refusal_final_text(kind: :policy, error: grok_refusal, attempts: 2, engine: :grok)
    expect(final).to include('(HTTP 403 policy) 3 times', "Provider said: #{said}", '/model (active: grok)', 'history_keep_tool_pairs')
  end

  it 'runs one recovery step: compacts and notices, then yields the final text, and re-raises what it cannot recover' do
    plans = []
    notices = []
    logs = []
    step = ->(refusals, error) { described_class.recover_refusal!(error: error, refusals: refusals, compactor: ->(plan) { plans << plan }, notice: ->(text) { notices << text }, log: ->(text) { logs << text }, engine: 'grok') }
    first = step.call(0, grok_refusal)
    expect(first).to eq(refusals: 1, text: nil)
    second = step.call(1, grok_refusal)
    expect(second).to eq(refusals: 2, text: nil)
    expect(plans).to eq([{ keep_pairs: 3, max_chars: 800 }, { keep_pairs: 1, max_chars: 400 }])
    expect(notices.length).to eq(2)
    third = step.call(2, grok_refusal)
    expect(third[:refusals]).to eq(2)
    expect(third[:text]).to include('3 times', "I'm sorry, I can't help with that request.")
    expect(logs.last).to include('recoveries exhausted')
    credentials = RuntimeError.new('Anthropic API Error: HTTP 401 (credentials). Check ai.anthropic.key.')
    expect { step.call(0, credentials) }.to raise_error(credentials)
    boom = RuntimeError.new('boom')
    expect { step.call(0, boom) }.to raise_error(boom)
  end

  it 'books the provider block on the runtime only when the denial is final' do
    runtime = Class.new do
      attr_reader :outcome, :blocker, :unmet

      def initialize
        @unmet = ['open_goal']
        @blocker = nil
      end

      def finish!(opts = {})
        @outcome = opts
      end
    end.new
    step = ->(refusals, error) { described_class.recover_refusal!(error: error, refusals: refusals, runtime: runtime, compactor: ->(_plan) {}, notice: ->(_text) {}) }
    expect(step.call(0, grok_refusal)[:text]).to be_nil
    expect(runtime.outcome).to be_nil
    expect(step.call(2, grok_refusal)[:text]).to include('3 times')
    expect(runtime.outcome).to include(status: 'blocked', stage: :provider, unmet: %w[open_goal provider_access_denied])
    fresh = runtime.class.new
    credentials = RuntimeError.new('Anthropic API Error: HTTP 401 (credentials). Check ai.anthropic.key.')
    expect { described_class.recover_refusal!(error: credentials, refusals: 0, runtime: fresh, compactor: ->(_plan) {}, notice: ->(_text) {}) }.to raise_error(credentials)
    expect(fresh.outcome).to include(status: 'blocked', stage: :provider)
    untouched = runtime.class.new
    expect { described_class.recover_refusal!(error: RuntimeError.new('boom'), refusals: 0, runtime: untouched, compactor: ->(_plan) {}, notice: ->(_text) {}) }.to raise_error(RuntimeError, 'boom')
    expect(untouched.outcome).to be_nil
  end
end
