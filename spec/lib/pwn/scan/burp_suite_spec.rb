# frozen_string_literal: true

require 'spec_helper'

describe PWN::Scan::BurpSuite do
  it 'should display information for authors' do
    authors_response = PWN::Scan::BurpSuite
    expect(authors_response).to respond_to :authors
  end

  it 'should display information for existing help method' do
    help_response = PWN::Scan::BurpSuite
    expect(help_response).to respond_to :help
  end
end
