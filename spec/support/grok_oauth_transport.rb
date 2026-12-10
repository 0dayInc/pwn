# frozen_string_literal: true

require 'net/http'
require 'rest-client'
require 'stringio'

# Exercise RestClient's real form encoding, response codes and redirect
# handling against xAI's OAuth and model endpoints; replace only the socket
# boundary. Shared by the Grok provider specs.
RSpec.shared_context 'offline Grok OAuth transport' do
  let(:engine) { { oauth: {} } }
  let(:device) do
    { device_code: 'fixture-device', user_code: 'FIXT-CODE', verification_uri: 'https://verify.invalid/device', expires_in: 60 }
  end
  let(:grant) { { access_token: 'fixture-access', refresh_token: 'fixture-refresh', expires_in: 3600 } }
  let(:catalog) { { data: [{ id: 'fixture-model' }] } }

  around do |example|
    out = $stdout
    err = $stderr
    $stdout = StringIO.new
    $stderr = StringIO.new
    example.run
  ensure
    $stdout = out
    $stderr = err
  end

  # Exercise RestClient's real form encoding, response codes and redirect handling;
  # replace only the socket boundary. An extra poll cannot block or hit the network.
  before do
    stub_const('PWN::Config::Env', { ai: { providers: { grok: engine } } })
    allow(Netrc).to receive(:read).and_return(Hash.new { %w[fixture-user fixture-password] })
    allow(PWN::HTTP::TransparentBrowser).to receive(:open).with(browser_type: :rest).and_return(browser: RestClient)
    allow(PWN::AI::Agent::ToolGuard).to receive(:protect_http!)
    allow(described_class).to receive(:persist_oauth_to_vault).and_return(false)
    allow(PWN::Auth::Prompt).to receive(:mask_password).and_raise(RSpec::Expectations::ExpectationNotMetError, 'Unexpected API key prompt')
    @now = 0
    @wire = []
    @replies = []
    allow(described_class).to receive(:sleep) { |seconds| @now += seconds }
    allow(Time).to receive(:now) { Time.at(1_700_000_000 + @now) }
    allow(Process).to receive(:clock_gettime).and_call_original
    allow(Process).to receive(:clock_gettime).with(Process::CLOCK_MONOTONIC) { @now }
    allow($stdin).to receive(:tty?).and_return(true)
    allow($stdout).to receive(:tty?).and_return(true)
    allow_any_instance_of(Net::HTTP).to receive(:start) { |http, &block| block.call(http) }
    allow_any_instance_of(Net::HTTP).to receive(:request) do |http, req, body = nil, &block|
      form = req.body_stream ? req.body_stream.read : (body || req.body)
      @wire << { method: req.method, host: http.address, port: http.port, path: req.path, tls: http.use_ssl?, peer: http.verify_mode,
                 form: URI.decode_www_form(form.to_s).to_h, auth: req['Authorization'], at: @now, timeout: http.read_timeout }
      raise RSpec::Expectations::ExpectationNotMetError, 'Unexpected HTTP request (fixture exhausted)' if @replies.empty?

      status, fields, headers, elapsed = @replies.shift
      @now += elapsed
      fields = fields.call if fields.is_a?(Proc)
      raise fields if fields.is_a?(StandardError)

      content = fields.is_a?(String) ? fields : JSON.generate(fields)
      io = Net::BufferedIO.new(StringIO.new("HTTP/1.1 #{status} Fixture\r\n#{headers}Content-Length: #{content.bytesize}\r\n\r\n#{content}"))
      response = Net::HTTPResponse.read_new(io)
      response.reading_body(io, true) { block.call(response) }
      response
    end
  end

  def reply(fields, status: 200, headers: '', elapsed: 0)
    @replies << [status, fields, headers, elapsed]
  end

  # Only the merge callback runs; no vault or sidecar is opened.
  def expect_vault_update(oauth)
    path = File.join(@pwn_spec_backup_root, 'synthetic-vault')
    PWN::Config::Env[:driver_opts] = { pwn_env_path: path }
    allow(File).to receive(:exist?).and_call_original
    allow(File).to receive(:exist?).with(path).and_return(true)
    allow(described_class).to receive(:persist_oauth_to_vault).and_call_original
    expect(PWN::Vault).to receive(:update).with(file: path, decryptor_file: "#{path}.decryptor").and_yield({ ai: { providers: { grok: { oauth: oauth } } } })
  end
end
