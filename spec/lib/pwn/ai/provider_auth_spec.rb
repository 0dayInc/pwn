# frozen_string_literal: true

require 'spec_helper'
require 'base64'
require 'openssl'
require 'tmpdir'

RSpec.describe 'Provider authentication settings' do
  let(:auth) { PWN::AI::ProviderAuth }

  it 'accepts the documented boolean opt-in without treating strings as consent' do
    expect(auth.options(oauth: true)).to eq(enroll: true)
    [false, nil].each { |value| expect(auth.options(oauth: value)).to eq({}) }
    existing = { enroll: false, scope: 'fixture-scope' }
    expect(auth.options(oauth: existing)).to equal(existing)
    ['true', [], 1].each do |value|
      expect { auth.options(oauth: value) }.to raise_error(ArgumentError, /oauth.*mapping/i)
    end
  end

  it 'requires a foreground terminal for consent and respects the noninteractive switch' do
    allow(ENV).to receive(:[]).and_call_original
    allow(ENV).to receive(:[]).with('PWN_NONINTERACTIVE').and_return(nil)
    allow($stdin).to receive(:tty?).and_return(true)
    allow($stdout).to receive(:tty?).and_return(true)
    expect(auth.interactive?).to be(true)
    expect(auth.interactive?(non_interactive: true)).to be(false)
    allow($stdout).to receive(:tty?).and_return(false)
    expect(auth.interactive?).to be(false)
    allow($stdout).to receive(:tty?).and_return(true)
    allow(ENV).to receive(:[]).with('PWN_NONINTERACTIVE').and_return('1')
    expect(auth.interactive?).to be(false)
  end

  it 'merges only grant fields into the selected encrypted vault and keeps the prior refresh token on renewal' do
    Dir.mktmpdir do |root|
      path = File.join(root, 'fixture.yaml')
      sidecar = File.join(root, 'fixture.decryptor')
      registration = { enroll: true, client_id: 'fixture-desktop', client_secret: 'fixture-secret', refresh_token: 'fixture-prior' }
      prior = { ai: { providers: { gemini: { oauth: registration.dup }, grok: { model: 'untouched' } } } }
      cipher = OpenSSL::Cipher.new('aes-256-cbc')
      keys = { key: Base64.strict_encode64(cipher.random_key), iv: Base64.strict_encode64(cipher.random_iv) }
      File.write(sidecar, YAML.dump(keys))
      File.binwrite(path, PWN::Vault.encrypt_data(keys.merge(data: YAML.dump(prior))))
      stub_const('PWN::Config::Env', prior.merge(driver_opts: { pwn_env_path: path, pwn_dec_path: sidecar }))
      grant = { bearer_token: 'fixture-access', expires_at: 123_456 }
      opts = registration.merge(code_verifier: 'not-for-disk')
      expect(auth.store(engine: :gemini, oauth: opts, tokens: grant.merge(code_verifier: 'not-for-disk'))).to be(true)
      expect(opts).to include(grant)
      saved = PWN::Vault.dump(keys.merge(file: path))
      expect(saved).to eq(ai: { providers: { gemini: { oauth: registration.merge(grant) }, grok: { model: 'untouched' } } })
      expect(PWN::Config::Env.dig(:ai, :providers, :gemini, :oauth)).to eq(saved.dig(:ai, :providers, :gemini, :oauth))
      expect(File.binread(path)).not_to include('fixture-access')
    end
  end

  it 'retains a valid session grant without creating a missing vault and refuses a blank replacement' do
    Dir.mktmpdir do |root|
      path = File.join(root, 'absent.yaml')
      registration = { enroll: true, client_id: 'fixture-desktop', client_secret: 'fixture-secret' }
      stub_const('PWN::Config::Env', { ai: { providers: { gemini: { oauth: registration.dup } } }, driver_opts: { pwn_env_path: path } })
      expect(auth.store(engine: :gemini, oauth: registration.dup, tokens: { bearer_token: 'fixture-good' })).to be(false)
      expect(PWN::Config::Env.dig(:ai, :providers, :gemini, :oauth)).to eq(registration.merge(bearer_token: 'fixture-good'))
      expect { auth.store(engine: :gemini, oauth: {}, tokens: { bearer_token: ' ' }) }.to raise_error(ArgumentError, /bearer/)
      expect(PWN::Config::Env.dig(:ai, :providers, :gemini, :oauth, :bearer_token)).to eq('fixture-good')
      expect(Dir.children(root)).to be_empty
    end
  end
end
