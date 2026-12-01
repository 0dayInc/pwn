# frozen_string_literal: true

require 'spec_helper'

describe PWN::RE::GhidraHeadless do
  it 'should display information for authors' do
    expect(described_class).to respond_to :authors
  end

  it 'should display information for existing help method' do
    expect(described_class).to respond_to :help
  end

  it 'analyze requires a binary path' do
    expect { described_class.analyze(bin: '') }.to raise_error(/bin is required/)
  end
end
