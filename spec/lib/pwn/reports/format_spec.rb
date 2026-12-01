# frozen_string_literal: true

require 'spec_helper'

describe PWN::Reports::Format do
  it 'should return data for help method' do
    expect(described_class.help).not_to be_nil
  end
end
