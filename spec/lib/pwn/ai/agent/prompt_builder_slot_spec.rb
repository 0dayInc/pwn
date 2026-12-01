# frozen_string_literal: true

require 'spec_helper'

describe PWN::AI::Agent::PromptBuilder do
  it 'reads the system role from the nested provider slot after the flat key is gone' do
    allow(PWN::Config::Env).to receive(:is_a?).and_call_original
    allow(PWN::Config::Env).to receive(:is_a?).with(Hash).and_return(true)
    allow(PWN::Config::Env).to receive(:dig) do |*args|
      case args
      when %i[ai active] then 'grok'
      when %i[ai providers grok] then { system_role_content: 'Operator role.' }
      when %i[ai grok] then nil
      end
    end

    expect(described_class.send(:engine_value, key: :system_role_content)).to eq('Operator role.')
  end
end
