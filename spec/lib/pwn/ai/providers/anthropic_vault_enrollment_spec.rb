# frozen_string_literal: true

require 'spec_helper'
require 'tmpdir'

RSpec.describe PWN::AI::Providers::Anthropic, 'credentials in a hardware vault' do
  let(:path) { File.join(@home, 'vault') }
  let(:driver) { { pwn_env_path: path } }
  let(:retired) { { bearer_token: 'fixture-retired-access', refresh_token: 'fixture-retired-refresh' } }
  let(:oauth) { retired }
  let(:document) { { ai: { active: :anthropic, providers: { anthropic: { model: 'fixture-model', oauth: oauth } } }, unrelated: 'keep' } }

  around do |example|
    previous = Thread.current[:pwn_request_runtime]
    Thread.current[:pwn_request_runtime] = nil
    Dir.mktmpdir('anthropic-vault-') do |home|
      @home = home
      example.run
    end
  ensure
    Thread.current[:pwn_request_runtime] = previous
  end

  before do
    allow(Dir).to receive(:home).and_return(@home)
    device = double('offline YubiKey')
    stub_const('PWN::Auth::YubiKey', device)
    allow(device).to receive(:challenge_response) { |opts| OpenSSL::HMAC.digest('SHA1', 'fixture-slot', opts.fetch(:challenge)) }
    @ciphertext = PWN::Vault.encrypt_data(data: YAML.dump(document), yubikey: { slot: 2, serial: '123456' })
    File.open(path, 'wb', 0o600) { |file| file.write(@ciphertext) }
    expect(@ciphertext).to start_with(PWN::Vault::YUBIKEY_HEADER)
    stub_const('PWN::Config::Env', PWN::Vault.dump(file: path).merge(driver_opts: driver.dup))

    # A loaded credential never needs another device tap, prompt or CLI sign-in.
    expect(device).not_to receive(:challenge_response)
    expect(PWN::Vault).not_to receive(:dump)
    expect(PWN::Vault).not_to receive(:update)
    expect(PWN::Auth::Prompt).not_to receive(:mask_password)
    expect($stdin).not_to receive(:gets)
    expect(Process).not_to receive(:spawn)
    expect(IO).not_to receive(:popen)
    expect(described_class).not_to receive(:system)
  end

  def expect_unchanged_vault
    expect(File.binread(path)).to eq(@ciphertext)
    expect(Dir.children(@home)).to eq(['vault'])
    expect(PWN::Config::Env).to eq(document.merge(driver_opts: driver))
  end

  {
    obtain_oauth_bearer_token: {},
    refresh_oauth_bearer_token: { refresh_token: 'fixture-retired-refresh' },
    get_models: { non_interactive: true }
  }.each do |entrypoint, options|
    it "refuses #{entrypoint} with a saved subscription grant before I/O and leaves the vault unchanged" do
      expect(RestClient::Request).not_to receive(:execute)
      expect(PWN::HTTP::TransparentBrowser).not_to receive(:open)
      expect do
        expect { described_class.public_send(entrypoint, options.dup) }.to raise_error(RuntimeError, %r{Pro/Max subscription enrollment is not supported.*ai\.anthropic\.oauth\.platform_access_token}) do |error|
          expect(error.full_message).not_to include(*retired.values)
        end
      end.to output('').to_stdout.and output('').to_stderr
      expect_unchanged_vault
    end
  end

  context 'with an externally issued Claude Platform token alongside the retired grant' do
    let(:oauth) { retired.merge(platform_access_token: 'fixture-platform-access') }

    it 'uses the loaded Platform token for one catalog GET without changing the vault' do
      models = [{ id: 'fixture-platform-model' }]
      expect(RestClient::Request).to receive(:execute).once do |request|
        expect(request).to include(method: :get, url: 'https://api.anthropic.com/v1/models', verify_ssl: true, max_redirects: 0)
        headers = request.fetch(:headers).transform_keys(&:to_s)
        expect(headers.fetch('authorization')).to eq('Bearer fixture-platform-access')
        expect(headers).not_to have_key('x-api-key')
        expect(headers.values.join(' ')).not_to include(*retired.values)
        instance_double(RestClient::Response, body: JSON.generate(data: models))
      end

      expect do
        expect(described_class.get_models(non_interactive: true)).to eq(models)
      end.to output('').to_stdout.and output('').to_stderr
      expect_unchanged_vault
    end
  end
end
