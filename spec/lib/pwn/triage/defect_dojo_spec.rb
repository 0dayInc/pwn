# frozen_string_literal: true

require 'spec_helper'

describe PWN::Triage::DefectDojo do
  it 'should display information for authors' do
    authors_response = PWN::Triage::DefectDojo
    expect(authors_response).to respond_to :authors
  end

  it 'should display information for existing help method' do
    help_response = PWN::Triage::DefectDojo
    expect(help_response).to respond_to :help
  end
end
