# frozen_string_literal: true

require 'spec_helper'

describe PWN::Queue do
  it 'should return data for help method' do
    help_response = PWN::Queue.help
    expect(help_response).not_to be_nil
  end
end
