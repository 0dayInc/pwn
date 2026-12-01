# frozen_string_literal: true

require 'spec_helper'

describe PWN::Auth do
  it 'should return data for help method' do
    help_response = PWN::Auth.help
    expect(help_response).not_to be_nil
  end
end
