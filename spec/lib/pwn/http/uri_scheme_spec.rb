# frozen_string_literal: true

require 'spec_helper'

describe PWN::HTTP::URIScheme do
  it 'should display information for authors' do
    authors_response = PWN::HTTP::URIScheme
    expect(authors_response).to respond_to :authors
  end

  it 'should display information for existing help method' do
    help_response = PWN::HTTP::URIScheme
    expect(help_response).to respond_to :help
  end
end
