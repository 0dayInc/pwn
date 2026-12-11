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

  describe 'renewal primitives shared by the engines' do
    let(:auth) { PWN::AI::ProviderAuth }
    let(:same) { ->(row) { row[:client_id] == 'c1' } }
    let(:usable) { ->(row) { row[:expires_at].to_i > 1_000 } }
    let(:current) { { client_id: 'c1', refresh_token: 'mine', bearer_token: 'stale', expires_at: 900 } }

    it 'picks a newer copy with a usable bearer first, else a newer rotated refresh token, else nothing' do
      live = { client_id: 'c1', refresh_token: 'rotated', bearer_token: 'fresh', expires_at: 4_000 }
      expect(auth.fresher_grant(current: current, candidates: [current, live], same_grant: same, usable: usable)).to eq(oauth: live, usable: true)

      expired = { client_id: 'c1', refresh_token: 'rotated', bearer_token: 'gone', expires_at: 950 }
      expect(auth.fresher_grant(current: current, candidates: [expired], same_grant: same, usable: usable)).to eq(oauth: expired, usable: false)

      older = { client_id: 'c1', refresh_token: 'older', bearer_token: 'gone', expires_at: 800 }
      same_token = { client_id: 'c1', refresh_token: 'mine', bearer_token: 'gone', expires_at: 950 }
      other_client = { client_id: 'c2', refresh_token: 'theirs', bearer_token: 'fresh', expires_at: 4_000 }
      placeholder = { client_id: 'c1', refresh_token: 'optional - set after enrollment', expires_at: 5_000 }
      expect(auth.fresher_grant(current: current, candidates: [older, same_token, other_client, placeholder, nil, 'text'], same_grant: same, usable: usable)).to be_nil
    end

    it 'serialises renewals per engine, re-entrantly for the holder, and independently across engines' do
      order = Queue.new
      first = Thread.new do
        auth.refresh_lock(engine: :grok) do
          order << :first_in
          sleep 0.05
          auth.refresh_lock(engine: :grok) { order << :reentered }
          order << :first_out
        end
      end
      sleep 0.01
      second = Thread.new { auth.refresh_lock(engine: :grok) { order << :second_in } }
      third = Thread.new { auth.refresh_lock(engine: :openai) { order << :other_engine } }
      [first, second, third].each(&:join)
      events = Array.new(order.size) { order.pop }
      expect(events.index(:second_in)).to be > events.index(:first_out)
      expect(events.index(:reentered)).to be_between(events.index(:first_in), events.index(:first_out))
      expect(events).to include(:other_engine)
    end

    it 'reads only the vault this process loaded, never a home-directory default, and only when it changed' do
      expect(auth.vault_oauth(engine: :grok)).to be_nil # no driver options → nothing to read

      path = File.join(@pwn_spec_backup_root, 'loaded-vault')
      key = Base64.strict_encode64('k' * 32)
      iv = Base64.strict_encode64('i' * 16)
      File.write("#{path}.decryptor", YAML.dump(key: key, iv: iv))
      File.write(path, YAML.dump(ai: { providers: { grok: { oauth: { refresh_token: 'from-disk', expires_at: 5 } } } }))
      PWN::Vault.encrypt(file: path, key: key, iv: iv)
      stub_const('PWN::Config::Env', { driver_opts: { pwn_env_path: path, pwn_dec_path: "#{path}.decryptor" }, ai: { providers: {} } })

      first = auth.vault_oauth(engine: :grok)
      expect(first[:oauth]).to eq(refresh_token: 'from-disk', expires_at: 5)
      expect(auth.vault_oauth(engine: :grok)).to be_nil, 'unchanged since the last look'
      expect(auth.vault_oauth(engine: :grok, force: true)[:oauth]).to include(refresh_token: 'from-disk')
      expect(auth.vault_oauth(engine: :openai)).to be_nil, 'no mapping for that engine'
      expect(auth.vault_seen!(engine: :grok)).to be(true)
    end
  end
end
