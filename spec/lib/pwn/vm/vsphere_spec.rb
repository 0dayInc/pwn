# frozen_string_literal: true

require 'spec_helper'

describe PWN::VM::Vsphere do
  it 'should display information for authors' do
    authors_response = PWN::VM::Vsphere
    expect(authors_response).to respond_to :authors
  end

  it 'should display information for existing help method' do
    help_response = PWN::VM::Vsphere
    expect(help_response).to respond_to :help
  end
end
