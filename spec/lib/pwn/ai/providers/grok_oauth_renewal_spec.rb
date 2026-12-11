# frozen_string_literal: true

require 'spec_helper'
require 'net/http'
require 'stringio'
require 'yaml'

# A refresh token is single-use at xAI. The 6-hour run that died with
# "Invalid xAI OAuth refresh response (HTTP 400)" had refreshed successfully
# five seconds earlier: the rotated grant was written to a slot the request
# runtime never read, so the next hop re-sent the consumed token. Renewal now
# lands where it is read, is shared with the live configuration and the
# vault, runs one at a time, and adopts a copy another holder already
# renewed instead of refreshing with a stale token.
RSpec.describe PWN::AI::Providers::Grok, 'OAuth renewal across copies of one grant' do
  include_context 'offline Grok OAuth transport'

  let(:settings) { { client_id: described_class::XAI_OAUTH_CLIENT_ID, token_uri: described_class::XAI_OAUTH_TOKEN_URI } }
  let(:registration) { settings.transform_values(&:dup) }
  let(:expired_grant) { settings.merge(bearer_token: 'stale-bearer', refresh_token: 'stale-refresh', expires_at: 1_700_000_000 - 10, grant_registration: registration) }
  let(:rotated) { { access_token: 'rotated-bearer', refresh_token: 'rotated-refresh', expires_in: 21_600 } }

  def runtime_with(oauth)
    runtime = PWN::AI::Agent::RequestRuntime.new(
      request: 'fixture', session_id: 'oauth-renewal', artifact_root: @pwn_spec_backup_root, trace: false,
      provider_config: { active: :grok, providers: { grok: { model: 'grok-fixture', oauth: Marshal.load(Marshal.dump(oauth)) } } }
    )
    Thread.current[:pwn_request_runtime] = runtime
    runtime
  end

  after { Thread.current[:pwn_request_runtime] = nil }

  it 'refreshes once per expiry inside a request and the next refresh uses the rotated token, not the consumed one' do
    runtime = runtime_with(expired_grant)
    reply(rotated)
    reply(catalog)
    expect(described_class.get_models(non_interactive: true)).to eq(catalog[:data])
    expect(@wire.map { |r| r[:path] }).to eq(%w[/oauth2/token /v1/models])
    expect(@wire.first[:form]).to include('grant_type' => 'refresh_token', 'refresh_token' => 'stale-refresh')
    expect(@wire.last[:auth]).to eq('Bearer rotated-bearer')
    expect(runtime.provider_config(:grok)[:oauth]).to include(bearer_token: 'rotated-bearer', refresh_token: 'rotated-refresh')
    expect(engine[:oauth]).to include(bearer_token: 'rotated-bearer', refresh_token: 'rotated-refresh'), 'the live configuration must carry the rotation for other threads and the next request'

    # The second hop of the same request reuses the bearer; after it expires
    # the refresh must present the rotated token.
    reply(catalog)
    described_class.get_models(non_interactive: true)
    expect(@wire.map { |r| r[:path] }).to eq(%w[/oauth2/token /v1/models /v1/models])
    @now += 21_600
    reply({ access_token: 'third-bearer', refresh_token: 'third-refresh', expires_in: 21_600 })
    reply(catalog)
    described_class.get_models(non_interactive: true)
    expect(@wire.map { |r| r[:path] }).to eq(%w[/oauth2/token /v1/models /v1/models /oauth2/token /v1/models])
    expect(@wire[3][:form]['refresh_token']).to eq('rotated-refresh')
    expect(@wire.last[:auth]).to eq('Bearer third-bearer')
  end

  it 'adopts the bearer the live configuration already renewed instead of refreshing a second time' do
    runtime = runtime_with(expired_grant)
    engine[:oauth] = expired_grant.merge(bearer_token: 'live-bearer', refresh_token: 'live-refresh', expires_at: 1_700_000_000 + 21_000)
    reply(catalog)
    expect(described_class.get_models(non_interactive: true)).to eq(catalog[:data])
    expect(@wire.map { |r| r[:path] }).to eq(%w[/v1/models])
    expect(@wire.last[:auth]).to eq('Bearer live-bearer')
    expect(runtime.provider_config(:grok)[:oauth]).to include(bearer_token: 'live-bearer', refresh_token: 'live-refresh')
  end

  it 'refreshes with the newer rotated token another holder saved when every bearer has expired' do
    runtime_with(expired_grant)
    engine[:oauth] = expired_grant.merge(bearer_token: 'live-bearer', refresh_token: 'live-refresh', expires_at: 1_700_000_000 - 5)
    reply(rotated)
    reply(catalog)
    described_class.get_models(non_interactive: true)
    expect(@wire.first[:form]['refresh_token']).to eq('live-refresh')
    expect(@wire.last[:auth]).to eq('Bearer rotated-bearer')
  end

  it 'reads the vault another pwn process wrote after a refusal and renews with its rotated token' do
    runtime_with(expired_grant)
    path = File.join(@pwn_spec_backup_root, 'shared-vault')
    key = Base64.strict_encode64('k' * 32)
    iv = Base64.strict_encode64('i' * 16)
    File.write("#{path}.decryptor", YAML.dump(key: key, iv: iv))
    other_process = expired_grant.merge(refresh_token: 'other-process-refresh', expires_at: 1_700_000_000 - 1)
    File.write(path, YAML.dump(ai: { providers: { grok: { oauth: other_process } } }))
    PWN::Vault.encrypt(file: path, key: key, iv: iv)
    PWN::Config::Env[:driver_opts] = { pwn_env_path: path, pwn_dec_path: "#{path}.decryptor" }
    PWN::AI::ProviderAuth.vault_seen!(engine: :grok) # unchanged since this process last looked: not read before the request

    reply({ error: 'invalid_grant', error_description: 'private-fixture' }, status: 400)
    reply(rotated)
    reply(catalog)
    expect(described_class.get_models(non_interactive: true)).to eq(catalog[:data])
    expect(@wire.map { |r| [r[:path], r[:form]['refresh_token']] }).to eq([['/oauth2/token', 'stale-refresh'], ['/oauth2/token', 'other-process-refresh'], ['/v1/models', nil]])
    expect($stdout.string + $stderr.string).not_to include('private-fixture', 'other-process-refresh', 'rotated-refresh')
  end

  it 'names the OAuth error code and the way back when no copy can renew the grant, never the description' do
    runtime_with(expired_grant)
    reply({ error: 'invalid_grant', error_description: 'private-fixture' }, status: 400)
    expect { described_class.get_models(non_interactive: true) }.to raise_error(RuntimeError) do |e|
      expect(e.message).to include('HTTP 400, invalid_grant', 'obtain_oauth_bearer_token')
      expect(e.message).not_to include('private-fixture')
    end
    expect(@wire.map { |r| r[:path] }).to eq(%w[/oauth2/token])
  end

  it 'serialises renewals so two threads of one request refreshing one grant send one refresh' do
    runtime = runtime_with(expired_grant)
    reply(rotated)
    2.times { reply(catalog) }
    threads = 2.times.map do
      Thread.new do
        Thread.current[:pwn_request_runtime] = runtime
        described_class.get_models(non_interactive: true)
      end
    end
    threads.each(&:join)
    expect(@wire.count { |r| r[:path] == '/oauth2/token' }).to eq(1)
    expect(@wire.count { |r| r[:path] == '/v1/models' }).to eq(2)
    expect(@wire.select { |r| r[:path] == '/v1/models' }.map { |r| r[:auth] }.uniq).to eq(['Bearer rotated-bearer'])
  end
end
