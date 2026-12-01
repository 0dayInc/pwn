# frozen_string_literal: true

require 'spec_helper'

describe PWN::Reports::Format::JSON do
  it 'should display information for authors' do
    authors_response = PWN::Reports::Format::JSON
    expect(authors_response).to respond_to :authors
  end

  it 'should display information for existing help method' do
    help_response = PWN::Reports::Format::JSON
    expect(help_response).to respond_to :help
  end

  it 'should respond to generate' do
    expect(PWN::Reports::Format::JSON).to respond_to :generate
  end
end
