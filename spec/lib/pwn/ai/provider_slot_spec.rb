# frozen_string_literal: true

require 'spec_helper'

describe 'provider slot after namespace hoist' do
  let(:ai) do
    {
      active: 'grok',
      providers: {
        grok: { model: 'fixture-model', key: 'fixture-key' }
      }
    }
  end

  it 'reads the nested model from the request runtime ai document' do
    runtime = PWN::AI::Agent::RequestRuntime.new(request: 'fixture', session_id: 'fixture', provider_config: ai, engine: :grok)
    expect(runtime.provider_config(:grok)[:model]).to eq('fixture-model')
  end

  it 'reads the nested model when the session title config is the ai document' do
    previous = Thread.current[:pwn_session_title_config]
    Thread.current[:pwn_session_title_config] = ai
    expect(PWN::AI::HttpRetry.provider_config(engine: :grok)[:model]).to eq('fixture-model')
  ensure
    Thread.current[:pwn_session_title_config] = previous
  end

  it 'still reads a legacy flat engine hash' do
    runtime = PWN::AI::Agent::RequestRuntime.new(
      request: 'fixture',
      session_id: 'fixture',
      provider_config: { active: 'openai', openai: { model: 'legacy-model' } },
      engine: :openai
    )
    expect(runtime.provider_config(:openai)[:model]).to eq('legacy-model')
  end
end
