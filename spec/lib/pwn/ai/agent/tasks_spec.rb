# frozen_string_literal: true

require 'spec_helper'

describe PWN::AI::Agent::Tasks do
  it 'should return data for help method' do
    help_response = PWN::AI::Agent::Tasks.help
    expect(help_response).not_to be_nil
  end
end
