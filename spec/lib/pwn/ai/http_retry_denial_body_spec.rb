# frozen_string_literal: true

require 'spec_helper'
require 'stringio'
require 'rest-client'

# A provider that answers with HTTP 401/403 explains itself only in the
# response body. The body (whole, redacted, never shortened) and the
# diagnostic response headers reach the RN log; request headers never do.
describe PWN::AI::HttpRetry, 'denial response bodies' do
  def response(opts = {})
    request = double('request', processed_headers: opts.fetch(:request_headers, { 'Authorization' => 'Bearer fixture-bearer-token-value', 'Content-Type' => 'application/json' }))
    instance_double(RestClient::Response, code: opts.fetch(:code, 403), body: opts.fetch(:body, ''), headers: opts.fetch(:headers, { content_type: 'application/json', cf_ray: 'a1b2c3d4-SLC', date: 'Mon, 07 Dec 2026 22:28:35 GMT' }), request: request)
  end

  def forbidden(opts = {})
    RestClient::Forbidden.new(response(opts))
  end

  it 'keeps the whole redacted body and only diagnostic response headers' do
    body = "{\"code\":\"permission-denied\",\"error\":\"I'm sorry, I can't help with that request.\",\"padding\":\"#{'x' * 6_000}\"}"
    detail = described_class.response_detail(error: forbidden(body: body, headers: { content_type: 'application/json', cf_ray: 'a1b2c3d4-SLC', set_cookie: 'session=private', x_request_id: 'req-1' }))
    expect(detail[:status]).to eq(403)
    expect(detail[:headers]).to eq('content_type' => 'application/json', 'cf_ray' => 'a1b2c3d4-SLC', 'x_request_id' => 'req-1')
    expect(detail[:body]).to eq(body)
    expect(detail[:body].length).to be > 6_000
  end

  it 'scrubs the request credentials a provider echoes back and masks secret patterns' do
    body = 'Invalid token fixture-bearer-token-value for key sk-abcdefghijklmnopqrstuvwxyz012345'
    detail = described_class.response_detail(error: forbidden(code: 401, body: body))
    expect(detail[:body]).not_to include('fixture-bearer-token-value')
    expect(detail[:body]).to include('[REDACTED:credential]')
    expect(detail[:body]).not_to include('sk-abcdefghijklmnopqrstuvwxyz012345')
  end

  it 'walks the cause chain to find the response and returns nil without one' do
    wrapped = begin
      begin
        raise forbidden(body: '{"error":"inner"}')
      rescue RestClient::Forbidden
        raise 'wrapper'
      end
    rescue RuntimeError => e
      e
    end
    expect(described_class.response_detail(error: wrapped)[:body]).to eq('{"error":"inner"}')
    expect(described_class.response_detail(error: RuntimeError.new('plain'))).to be_nil
    expect(described_class.response_detail(error: RestClient::Forbidden.new(nil))).to be_nil
  end

  it 'summarizes JSON, HTML and plain bodies into one provider line' do
    expect(described_class.response_message(error: forbidden(body: '{"code":"permission-denied","error":"I\'m sorry, I can\'t help with that request."}'))).to eq("permission-denied: I'm sorry, I can't help with that request.")
    expect(described_class.response_message(error: forbidden(body: '{"error":{"type":"permission_error","message":"Your account does not have access to this model."}}'))).to eq('permission_error: Your account does not have access to this model.')
    expect(described_class.response_message(error: forbidden(body: '<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head><body>blocked</body></html>'))).to eq('HTML page: Attention Required! | Cloudflare')
    expect(described_class.response_message(error: forbidden(body: "first line\nsecond line"))).to eq('first line')
    expect(described_class.response_message(error: forbidden(body: ''))).to eq('')
    expect(described_class.response_message(error: forbidden(body: "{\"message\":\"#{'y' * 2_000}\"}")).length).to eq(512)
  end

  it 'classifies denials from the body, the edge headers and the status' do
    expect(described_class.denial_kind(error: forbidden(body: '{"code":"permission-denied","error":"I\'m sorry, I can\'t help with that request."}'))).to eq(:policy)
    expect(described_class.denial_kind(error: forbidden(body: '{"error":{"code":"content_policy_violation","message":"flagged"}}'))).to eq(:policy)
    expect(described_class.denial_kind(error: forbidden(body: '{"error":{"code":"insufficient_quota","message":"Credits exhausted."}}'))).to eq(:quota)
    expect(described_class.denial_kind(error: forbidden(body: '{"error":"Reasoning effort xhigh is not available on your current subscription."}'))).to eq(:plan)
    expect(described_class.denial_kind(error: forbidden(body: '{"error":"Incorrect API key provided."}'))).to eq(:credentials)
    expect(described_class.denial_kind(error: forbidden(body: 'blocked', headers: { cf_mitigated: 'challenge' }))).to eq(:edge)
    expect(described_class.denial_kind(error: forbidden(body: '<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head><body>Sorry, you have been blocked</body></html>', headers: { content_type: 'text/html' }))).to eq(:edge)
    expect(described_class.denial_kind(error: forbidden(body: '{"error":"nope"}'))).to eq(:access)
    expect(described_class.denial_kind(error: forbidden(code: 401, body: ''))).to eq(:credentials)
    expect(described_class.denial_kind(error: RestClient::TooManyRequests.new(response(code: 429, body: '{}')))).to be_nil
    expect(described_class.denial_kind(error: RuntimeError.new('boom'))).to be_nil
  end

  it 'writes status, diagnostic headers and the whole body to the RN log and only the summary to the console line' do
    path = PWN::Log::Log.start_debug(tee: StringIO.new, path: "/tmp/pwn-ai-DEBUG-#{Process.pid}-denial.log")
    body = "{\"code\":\"permission-denied\",\"error\":\"I'm sorry, I can't help with that request.\",\"padding\":\"#{'z' * 5_000}\"}"
    line = described_class.report_event(label: 'grok', error: forbidden(body: body), http_method: :post, rest_call: 'chat/completions', extra: 'denied', quiet: true)
    expect(line).to include('http_status=403', "provider_said=permission-denied: I'm sorry, I can't help with that request.")
    expect(line).not_to include('zzzz')
    logged = File.read(path)
    expect(logged).to include('http_headers=', 'cf_ray', 'a1b2c3d4-SLC')
    expect(logged).to include("http_body=#{body}")
    expect(logged).not_to include('fixture-bearer-token-value')
  ensure
    PWN::Log::Log.stop_debug if defined?(PWN::Log::Log)
  end

  it 'adds the response detail to Log.note_exception! so a denial never reaches the RN log as a bare sentence' do
    path = PWN::Log::Log.start_debug(tee: StringIO.new, path: "/tmp/pwn-ai-DEBUG-#{Process.pid}-note.log")
    err = forbidden(body: '{"code":"permission-denied","error":"I\'m sorry, I can\'t help with that request."}')
    PWN::Log::Log.note_exception!(where: 'Loop.run', error: err)
    logged = File.read(path)
    expect(logged).to include('exception Loop.run RestClient::Forbidden')
    expect(logged).to include('http_status=403', 'http_headers=', 'http_body={"code":"permission-denied"')
  ensure
    PWN::Log::Log.stop_debug if defined?(PWN::Log::Log)
  end
end
