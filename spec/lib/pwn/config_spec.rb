# frozen_string_literal: true

require 'spec_helper'

describe PWN::Config do
  it 'keeps management, backup, migration, and loaded settings under this namespace' do
    expect(described_class.constants(false)).to include(:Mgmt, :Backup, :Migrate, :Env)
    expect(PWN.const_defined?(:Vault, false)).to be(true)
    expect(PWN.const_defined?(:Config, false)).to be(true)
    expect(PWN.const_defined?(:Env, false)).to be(false)
    expect(PWN.const_defined?(:Migrate, false)).to be(false)
    expect(PWN.const_defined?(:Backups, false)).to be(false)
  end
end
