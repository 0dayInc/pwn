# frozen_string_literal: true

require 'spec_helper'

describe PWN::DB do
  it 'should return data for help method' do
    help_response = PWN::DB.help
    expect(help_response).not_to be_nil
  end
end
