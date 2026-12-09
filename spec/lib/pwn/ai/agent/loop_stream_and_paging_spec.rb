# frozen_string_literal: true

require 'spec_helper'
require 'json'

# Regression for mission 74872852: an Ollama stream that stopped before its
# done frame ended a 67-minute mission with no final text, and 231
# artifact_read calls paged a 52 KB file in 1 KB steps — twice — although the
# history keeps only six tool pairs.
RSpec.describe 'engine stream truncation and page-by-page reads' do
  include_context 'pwn tmp sandbox'

  describe PWN::AI::HttpRetry do
    it 'treats a truncated or reset provider stream as transient, like a 504' do
      [
        'ERROR: Ollama incomplete native stream for api/chat: missing terminal done frame',
        'ERROR: Ollama incomplete stream for v1/chat/completions: missing terminal event',
        'ERROR: Ollama malformed native stream for api/chat: expected message object',
        'end of file reached',
        'Connection reset by peer'
      ].each do |message|
        expect(described_class.retryable?(error: RuntimeError.new(message))).to be(true), message
      end
      expect(described_class.retryable?(error: RuntimeError.new('HTTP 401 Unauthorized'))).to be(false)
      expect(described_class.retryable?(error: RuntimeError.new('undefined method for nil'))).to be(false)
    end

    it 'is what both retry layers consult' do
      error = RuntimeError.new('ERROR: Ollama incomplete native stream for api/chat: missing terminal done frame')
      expect(PWN::AI::Agent::ProviderHop.transient?(error: error)).to be(true)
      runtime = PWN::AI::Agent::RequestRuntime.new(request: 'x', session_id: 'stream', request_id: 'stream', artifact_root: File.join(@tmp, 'requests'), trace: false, retrieve: false)
      expect(runtime.send(:provider_transient?, error)).to be(true)
    end
  end

  describe PWN::AI::Agent::Progress do
    let(:source) { '/home/op/.pwn/workspaces/runtime/webapp/session_dump.txt' }

    def page(offset)
      JSON.generate(success: true, result: { handle: nil, path: source, offset: offset, bytes: 1066, total_bytes: 51_748, next_offset: offset + 1066, eof: false, body: 'x' * 1066 })
    end

    before do
      described_class.reset!
      described_class.begin!(request: 'pentest the web app')
    end

    after { described_class.reset! }

    it 'redirects the seventh page of one source to extraction instead of dispatching it, once' do
      6.times do |n|
        expect(described_class.paging_redirect(name: 'artifact_read', args: { path: source, offset: n * 1066 }, keep_pairs: 6)).to be_nil
        described_class.note!(name: 'artifact_read', args: { path: source, offset: n * 1066 }, result: page(n * 1066))
      end
      raw = described_class.paging_redirect(name: 'artifact_read', args: JSON.generate(path: source, offset: 6396), keep_pairs: 6)
      parsed = JSON.parse(raw)
      expect(parsed).to include('success' => false, 'code' => 'PAGING_LOOP', 'source' => source, 'pages_read' => 6, 'total_bytes' => 51_748)
      expect(parsed['error']).to include('artifact_grep').and include('left the context')
      expect(PWN::AI::Agent::Learning::Mistakes.harness_decision?(raw: raw)).to be(true)
      expect(described_class.paging_redirect(name: 'artifact_read', args: { path: source, offset: 6396 }, keep_pairs: 6)).to be_nil
      expect(described_class.block).to include("paged by hand: #{File.basename(source)}×6")
    end

    it 'does not fire for short files, other tools or a source the model has since grepped' do
      3.times { |n| described_class.note!(name: 'artifact_read', args: { handle: 'r/a.bin', offset: n * 1066 }, result: page(n * 1066)) }
      expect(described_class.paging_redirect(name: 'artifact_read', args: { handle: 'r/a.bin', offset: 3198 }, keep_pairs: 6)).to be_nil
      expect(described_class.paging_redirect(name: 'shell', args: { command: 'cat x' }, keep_pairs: 2)).to be_nil
      7.times { |n| described_class.note!(name: 'artifact_read', args: { path: source, offset: n * 1066 }, result: page(n * 1066)) }
      described_class.note!(name: 'artifact_grep', args: { path: source, pattern: 'cookie' }, result: '{"success":true,"result":{"matches":[]}}')
      expect(described_class.paging_redirect(name: 'artifact_read', args: { path: source, offset: 7462 }, keep_pairs: 6)).to be_nil
    end

    it 'is consulted by the loop before any dispatch' do
      src = File.read(PWN::AI::Agent::Loop.method(:run).source_location.first)
      expect(src).to include('Progress.paging_redirect(name: opts[:tool_call].dig(:function, :name)')
    end
  end
end
