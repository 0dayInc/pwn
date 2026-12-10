# frozen_string_literal: true

require 'spec_helper'
require 'tmpdir'

describe PWN::AI::Agent::Result do
  it 'redacts credentials in a deep cyclic environment without recursive traversal' do
    env = { token: 'fixture-secret' }
    10_000.times { env = { nested: env } }
    env[:self] = env
    stub_const('PWN::Config::Env', env)
    expect(described_class.redact(content: 'fixture-secret')).to eq('<<<REDACTED>>>')
  end

  it 'rejects cyclic and excessively nested tool results with a JSON nesting error' do
    cyclic = []
    cyclic << cyclic
    deep = 'leaf'
    10_000.times { deep = [deep] }
    [cyclic, deep].each do |value|
      expect { described_class.page(value: value) }.to raise_error(JSON::NestingError)
    end
  end

  it 'preserves shared result branches and binary wrappers without mutating the source' do
    shared = { text: "\xff".b }
    expect(described_class.page(value: [shared, shared])).to eq(
      [{ text: { encoding: 'base64', body: '/w==' } }, { text: { encoding: 'base64', body: '/w==' } }]
    )
    expect(shared[:text]).to eq("\xff".b)
  end

  it 'retags binary UTF-8 text so JSON.generate does not raise on a leading E2 byte' do
    text = "status \u2022 ok".b
    expect(text.encoding).to eq(Encoding::ASCII_8BIT)
    paged = described_class.page(value: { stdout: text })
    expect(paged[:stdout].encoding).to eq(Encoding::UTF_8)
    expect(paged[:stdout]).to eq("status \u2022 ok")
    expect { JSON.generate(success: true, result: paged) }.not_to raise_error
    expect(described_class.utf8_text(text: text)).to eq("status \u2022 ok")
  end

  it 'does not warn or raise when JSON.generate sees binary-tagged or malformed text' do
    require 'pwn'
    binary = "status \u2022 ok".b
    malformed = "\xff\xfe".b
    err = +''
    prev = $stderr
    $stderr = StringIO.new
    generated = JSON.generate(stdout: binary)
    dumped = JSON.dump(stdout: binary.dup)
    wired = { stdout: binary.dup }.to_json
    scrubbed = JSON.generate(stdout: malformed)
    err = $stderr.string
    expect(err).not_to include('UTF-8 string passed as BINARY')
    expect(generated).to include('status')
    expect(dumped).to include('status')
    expect(wired).to include('status')
    expect { JSON.parse(scrubbed) }.not_to raise_error
  ensure
    $stderr = prev
  end

  it 'preserves the JSON nesting boundary for finite valid results' do
    value = 'leaf'
    100.times { value = [value] }
    expect(JSON.generate(described_class.page(value: value))).to eq(JSON.generate(value))
    expect { described_class.page(value: [value]) }.to raise_error(JSON::NestingError)
  end

  around do |example|
    Dir.mktmpdir('pwn-result-') do |dir|
      @artifact_root = dir
      example.run
    end
  end

  before { stub_const('PWN::Runtime::ArtifactRegistry::ROOT', @artifact_root) }

  it 'spills real Dispatch output before redaction while retaining failure status' do
    PWN::AI::Agent::Registry.discover
    file = File.join(@artifact_root, 'strings.txt')
    size = 50 * 1024 * 1024
    row = "strings payload\n"
    content = (row * ((size / row.bytesize) + 1)).byteslice(0, size)
    File.binwrite(file, content)
    response = JSON.parse(PWN::AI::Agent::Dispatch.call(
                            tool_call: { function: { name: 'shell', arguments: { command: "cat #{file}; exit 7", timeout: 5 } } },
                            scope_path: File.join(@artifact_root, 'absent.yml')
                          ))
    result = response.fetch('result')
    expect(result['exit']).to eq(7)
    expect(result['artifact']).to be_a(Hash)
    saved = JSON.parse(File.binread(result['artifact']['path']))
    expect(saved['stdout']).to eq(content)
    expect(saved['exit']).to eq(7)
    expect(PWN::AI::Agent::Loop.send(:retryable_execution_failure?, raw: JSON.generate(response))).to eq(true)
  end

  it 'pages and searches through actual tool schemas within the smallest inline budget' do
    PWN::AI::Agent::Registry.discover
    allow(PWN::Config::Env).to receive(:dig).and_call_original
    allow(PWN::Config::Env).to receive(:dig).with(:ai, :agent, :artifact_max_tokens).and_return(1024)
    raw = ("\x00\xff".b * 4096) + "needle-at-end\n".b
    expect(raw.bytesize).to be > described_class.token_limit
    expect(raw.bytesize / described_class.page_length).to be > 6 # more pages than history_keep_tool_pairs
    summary = JSON.parse(described_class.condition(content: raw, session_id: 'roundtrip'))
    handle = summary.fetch('artifact').fetch('handle')
    reconstructed = +''.b
    offset = 0
    compacted = false
    messages = [{ role: 'system', content: 'Read the saved bytes.' }, { role: 'user', content: 'Inspect the dump.' }]
    loop do
      tc = { id: "page-#{offset}", function: { name: 'artifact_read', arguments: { handle: handle, offset: offset, length: 50_000_000 } } }
      response = PWN::AI::Agent::Dispatch.call(tool_call: tc, scope_path: File.join(@artifact_root, 'absent.yml'))
      safe = described_class.condition(content: response)
      expect(safe.bytesize).to be <= described_class.token_limit
      page = JSON.parse(safe).fetch('result')
      expect(page).not_to have_key('artifact')
      reconstructed << Base64.strict_decode64(page.fetch('body'))
      messages << { role: 'assistant', content: '', tool_calls: [tc] }
      messages << { role: 'tool', tool_call_id: tc[:id], content: safe }
      prior_length = messages.length
      PWN::AI::Agent::Loop.send(:compact_history!, messages: messages)
      compacted ||= messages.length < prior_length
      expect(messages.length).to be <= 14
      break if page.fetch('eof')

      expect(page.fetch('next_offset')).to be > offset
      offset = page.fetch('next_offset')
    end
    expect(compacted).to be(true)
    expect(reconstructed).to eq(raw)
    response = PWN::AI::Agent::Dispatch.call(
      tool_call: { function: { name: 'artifact_grep', arguments: { handle: handle, regex: 'needle-at-end' } } },
      scope_path: File.join(@artifact_root, 'absent.yml')
    )
    safe = described_class.condition(content: response)
    expect(safe.bytesize).to be <= described_class.token_limit
    expect(JSON.parse(safe).dig('result', 'matches')).not_to be_empty
  end

  it 'preserves oversized results byte for byte instead of truncating' do
    raw = ("strings row\n" * 10_000).b + "\x00\xff".b
    summary = JSON.parse(described_class.condition(content: raw, session_id: 'paging-test'))
    expect(summary['artifact']['handle']).to match(%r{\Apaging-test/[0-9a-f]{8}\.bin\z})
    expect(File.binread(summary['artifact']['path'])).to eq(raw)
    expect(summary['artifact']['sha256']).to eq(Digest::SHA256.hexdigest(raw))
    expect(summary['summary']).to include('artifact_read', 'artifact_grep')
    expect(JSON.generate(summary).bytesize).to be < described_class.token_limit
  end

  it 'spills above the configured conservative token bound' do
    allow(PWN::Config::Env).to receive(:dig).and_call_original
    allow(PWN::Config::Env).to receive(:dig).with(:ai, :agent, :artifact_max_tokens).and_return(2048)
    expect(described_class.condition(content: 'x' * 2048)).to eq('x' * 2048)
    expect(JSON.parse(described_class.condition(content: 'x' * 2049))['artifact']['bytes']).to eq(2049)
  end
  it 'should display information for authors' do
    authors_response = PWN::AI::Agent::Result
    expect(authors_response).to respond_to :authors
  end

  it 'should display information for existing help method' do
    help_response = PWN::AI::Agent::Result
    expect(help_response).to respond_to :help
  end

  it 'uses LOCAL_DEFAULT_MAX when active engine is ollama (0.3)' do
    allow(PWN::Config::Env).to receive(:dig).and_call_original
    allow(PWN::Config::Env).to receive(:dig).with(:ai, :active).and_return('ollama')
    allow(PWN::Config::Env).to receive(:dig).with(:ai, :ollama, :result_max).and_return(nil)
    expect(described_class.default_max).to eq described_class::LOCAL_DEFAULT_MAX
    big = 'x' * 10_000
    out = described_class.condition(content: big)
    expect(out.length).to be < 10_000
    expect(out).to include('artifact_read')
  end

  # A local engine at the 1024-byte inline floor used to get 32-byte pages and
  # a 32-byte preview: a 4.5 KB curl result took 142 artifact_read calls and
  # the mission stalled blind. Pages and previews must stay usable while every
  # read envelope and spill summary still fits the inline budget, and the
  # budget follows the free window (a quarter of it per result, 4-64 KB), not
  # a count of retained tool pairs: the transcript keeps results until it is
  # compacted, so one result's size is bounded by the window alone.
  describe 'page and preview sizing at the local inline floor' do
    before do
      allow(PWN::Config::Env).to receive(:dig).and_call_original
      allow(PWN::Config::Env).to receive(:dig).with(:ai, :active).and_return('ollama')
      allow(PWN::Config::Env).to receive(:dig).with(:ai, :providers, :ollama, :result_max).and_return(4_000)
      allow(PWN::Config::Env).to receive(:dig).with(:ai, :providers, :ollama, :num_ctx).and_return(nil)
      allow(PWN::Config::Env).to receive(:dig).with(:ai, :ollama, :num_ctx).and_return(nil)
      allow(PWN::Config::Env).to receive(:dig).with(:ai, :agent, :artifact_max_tokens).and_return(nil)
    end

    it 'sizes the inline budget from the window before any hop is measured, and keeps pages and previews usable' do
      expect(described_class.context_floor).to eq(2048)
      expect(described_class.window_tokens).to eq(32_768)
      expect(described_class.output_tokens).to eq(4_096)
      expect(described_class.budget_tokens).to eq(24_371)
      # (32768 - 4096) * 2.5 chars/token * 0.85, minus a 40% fixed-prompt assumption.
      expect(described_class.free_chars).to eq(28_160)
      expect(described_class.evidence_limit).to eq(7_040)
      expect(described_class.token_limit).to eq(7_040)
      expect(described_class.page_length).to eq(4_394)
      expect(described_class.preview_length).to eq(2_406)
      expect(described_class.tail_length).to eq(1_203)
    end

    it 'grows the budget from the provider token count and backs off when a hop fills the window' do
      described_class.reset_budget!
      progress = "[pwn-ai] PROGRESS #{'p' * 1_700}"
      messages = [{ role: 'system', content: 'x' * 12_000 }, { role: 'user', content: 'scan 127.0.0.1' },
                  { role: 'user', content: progress },
                  { role: 'assistant', content: '', tool_calls: [{ id: 'c1', function: { name: 'shell', arguments: '{"command":"curl -s http://127.0.0.1/"}' } }] },
                  { role: 'tool', tool_call_id: 'c1', content: 'y' * 1_500 }]
      tools = [{ type: 'function', function: { name: 'shell', description: 'd' * 400, parameters: { type: 'object' } } }]
      fixed = JSON.generate(tools).bytesize + 12_000 + 14 + progress.bytesize
      chars = fixed + 1_500 + JSON.generate(messages[3][:tool_calls]).bytesize
      state = described_class.calibrate!(messages: messages, tools: tools, usage: { prompt_tokens: (chars / 3.2).round })
      expect(state[:cpt]).to be_within(0.05).of(3.2)
      expect(state[:fixed]).to eq(fixed)
      expect(state[:chars]).to eq(chars - JSON.generate(tools).bytesize)
      expect(state[:samples]).to eq(1)
      expect(described_class.budget).to equal(state)
      # 28672 * 3.2 * 0.85 - fixed ≈ 64 KB of free window; a quarter of it per result.
      expect(described_class.free_chars).to be_between(62_000, 66_000)
      expect(described_class.evidence_limit).to eq((described_class.free_chars * 0.25).floor)
      expect(described_class.token_limit).to eq(described_class.evidence_limit)
      expect(described_class.history_tool_max_chars).to eq(described_class.token_limit)
      expect(described_class.page_length).to be > 8_192

      inline = described_class.evidence_limit
      overflow = described_class.calibrate!(messages: messages, tools: tools, usage: { prompt_tokens: 31_000 })
      expect(overflow[:overflow]).to eq(1)
      expect(overflow[:samples]).to eq(1)
      expect(described_class.evidence_limit).to be < inline
      expect(described_class.calibrate!(messages: messages, tools: tools, usage: {})).to be_nil
      described_class.reset_budget!
      expect(described_class.budget).to be_nil
      expect(described_class.evidence_limit).to eq(7_040)
    end

    it 'sizes a hosted engine from its known window up to the 64 KB inline cap, and lets context_window override the table' do
      allow(PWN::Config::Env).to receive(:dig).with(:ai, :active).and_return('openai')
      expect(described_class.window_tokens).to eq(128_000)
      expect(described_class.output_tokens).to eq(8_192)
      expect(described_class.keep_pairs).to eq(8)
      expect(described_class.free_chars).to eq(126_592)
      expect(described_class.evidence_limit).to eq(31_648)
      expect(described_class.token_limit).to eq(31_648)
      allow(PWN::Config::Env).to receive(:dig).with(:ai, :active).and_return('gemini')
      expect(described_class.evidence_limit).to eq(described_class::INLINE_MAX)
      allow(PWN::Config::Env).to receive(:dig).with(:ai, :active).and_return('openai')
      allow(PWN::Config::Env).to receive(:dig).with(:ai, :providers, :openai, :context_window).and_return(16_000)
      expect(described_class.window_tokens).to eq(16_000)
      expect(described_class.keep_pairs).to eq(4)
      allow(PWN::Config::Env).to receive(:dig).with(:ai, :agent, :history_keep_tool_pairs).and_return(3)
      expect(described_class.keep_pairs).to eq(3)
      described_class.reset_budget!
    end

    it 'keeps an unknown engine on the fixed budget' do
      allow(PWN::Config::Env).to receive(:dig).with(:ai, :active).and_return('someengine')
      expect(described_class.window_tokens).to eq(0)
      expect(described_class.budget_tokens).to eq(0)
      expect(described_class.free_chars).to eq(0)
      expect(described_class.evidence_limit).to eq(0)
      expect(described_class.keep_pairs).to eq(6)
      described_class.calibrate!(messages: [{ role: 'user', content: 'hi' }], usage: { prompt_tokens: 1 })
      expect(described_class.token_limit).to eq(described_class::DEFAULT_MAX / 4)
      described_class.reset_budget!
    end

    it 'keeps the 1024-byte floor when the context window is small and lets artifact_max_tokens override it' do
      allow(PWN::Config::Env).to receive(:dig).with(:ai, :providers, :ollama, :num_ctx).and_return(8_192)
      expect(described_class.context_floor).to eq(512)
      expect(described_class.evidence_limit).to be < described_class::INLINE_MIN
      expect(described_class.token_limit).to eq(1024)
      allow(PWN::Config::Env).to receive(:dig).with(:ai, :agent, :artifact_max_tokens).and_return(4_096)
      expect(described_class.token_limit).to eq(4_096)
    end

    it 'keeps an artifact_read envelope for a full page under the inline budget in both modes' do
      Dir.mktmpdir do |dir|
        path = File.join(dir, 'result.bin')
        File.binwrite(path, JSON.generate(stdout: "HTTP/1.1 200 OK\r\nServer: Kestrel\r\n<!DOCTYPE html>\n#{'<a href="/x?y=1">link</a>\n' * 200}", exit: 0))
        %w[base64 text].each do |mode|
          page = PWN::Runtime::ArtifactRegistry.read_page(path: path, offset: 0, length: described_class.page_length, max_length: described_class.page_length, mode: mode)
          expect(page[:bytes]).to eq(described_class.page_length)
          envelope = JSON.generate(success: true, result: page.merge(handle: '20261202_023630_5d14ecf7/d1d77b0b.bin'), effect: 'read')
          expect(envelope.bytesize).to be < described_class.token_limit
        end
      end
    end

    it 'spills with a readable head and tail that still fit the inline budget' do
      content = JSON.generate(stdout: "=== HEADERS ===\nHTTP/1.1 200 OK\r\nServer: Kestrel\r\n#{'x' * (described_class.token_limit + 500)}\n=== END ===", exit: 0)
      summary = JSON.parse(described_class.condition(content: content), symbolize_names: true)
      expect(summary[:preview].bytesize).to be >= 128
      expect(summary[:preview]).to include('Server: Kestrel')
      expect(summary[:tail]).to include('=== END ===')
      expect(summary[:tail_offset]).to eq(content.bytesize - described_class.tail_length)
      expect(summary[:lines]).to eq(0)
      expect(JSON.generate(summary).bytesize).to be < described_class.token_limit
    end
  end
end
