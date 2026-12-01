# frozen_string_literal: true

require 'spec_helper'

describe PWN::Doc::ScannableCodes do
  it 'should display information for authors' do
    authors_response = PWN::Doc::ScannableCodes
    expect(authors_response).to respond_to :authors
  end

  it 'should display information for existing help method' do
    help_response = PWN::Doc::ScannableCodes
    expect(help_response).to respond_to :help
  end
end
