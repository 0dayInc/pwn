# frozen_string_literal: true

require 'spec_helper'
require 'rest-client'
require 'net/http'

# Net::HTTP yields binary chunks. A streamed tool reply that carries one
# non-ASCII character (an ellipsis, a dash) must still be replayed as a
# provider message with its tool calls; invalid UTF-8 is an explicit error,
# never a silent display-only preview. A mission died on exactly this: the
# model announced artifact_grep with a non-ASCII character in its reply and
# the loop finished with "A requested action was not processed."
{
  PWN::AI::Providers::Ollama => :ollama,
  PWN::AI::Providers::OpenWebUI => :openwebui
}.each do |provider, key|
  RSpec.describe provider, 'streamed tool replies with non-ASCII text' do
    let(:tool_call) { { function: { name: 'artifact_grep', arguments: { handle: 'sess/ab12cd34.bin', regex: 'Server:' } } } }
    let(:tools) { [{ type: 'function', function: { name: 'artifact_grep', parameters: { type: 'object', properties: {} } } }] }

    before do
      stub_const('PWN::Config::Env', { ai: { key => { model: 'fixture', key: 'fixture-key', base_uri: 'https://example.test' } } })
      allow(PWN::HTTP::TransparentBrowser).to receive(:open).and_return(browser: RestClient)
      provider.instance_variable_set(:@strict_system_cache, nil)
      allow(RestClient::Request).to receive(:execute) do |args|
        if args[:url].end_with?('/show')
          '{}'
        else
          response = instance_double(Net::HTTPResponse, code: '200')
          allow(response).to receive(:read_body) { |&blk| @chunks.each { |chunk| blk.call(chunk) } }
          args.fetch(:block_response).call(response)
        end
      end
      @previews = []
      @previous_preview = Thread.current[:pwn_stream_preview]
      Thread.current[:pwn_stream_preview] = ->(*preview) { @previews << preview }
    end

    after do
      Thread.current[:pwn_stream_preview] = @previous_preview
      provider.instance_variable_set(:@strict_system_cache, nil)
    end

    def native_frames(content)
      [
        { model: 'fixture', message: { role: 'assistant', content: content, tool_calls: [tool_call] }, done: false }.to_json,
        { model: 'fixture', message: { role: 'assistant', content: '' }, done: true, done_reason: 'stop' }.to_json
      ].map { |frame| "#{frame}\n" }.join
    end

    it 'replays a binary-chunked tool reply that contains an ellipsis instead of previewing it' do
      wire = native_frames('Let me read the full content… via artifact_grep.').b
      @chunks = [wire.byteslice(0, 40), wire.byteslice(40, wire.bytesize)]
      response = provider.chat_with_tools(messages: [{ role: 'user', content: 'fixture' }], tools: tools, timeout: 1)
      body = response.is_a?(String) ? JSON.parse(response, symbolize_names: true) : response
      body = JSON.parse(body.to_s, symbolize_names: true) unless body.is_a?(Hash)
      message = body[:message] || body.dig(:choices, 0, :message)
      expect(Array(message[:tool_calls]).length).to eq(1)
      expect(message[:tool_calls].first.dig(:function, :name)).to eq('artifact_grep')
      expect(message[:content]).to include('content…')
      expect(@previews).to be_empty
    end

    it 'rejects a tool reply with invalid UTF-8 instead of replaying or previewing it' do
      wire = native_frames('Let me read the full content via artifact_grep.').b
      @chunks = [wire.sub('artifact_grep.', "artifact_grep \xFF.".b)]
      expect do
        provider.chat_with_tools(messages: [{ role: 'user', content: 'fixture' }], tools: tools, timeout: 1)
      end.to raise_error(RuntimeError, /invalid UTF-8/)
      expect(@previews).to be_empty
    end
  end
end
