# frozen_string_literal: true

require 'spec_helper'
require 'stringio'

# /debug and /trace are the troubleshooting record. The old 240-char value cap
# cut a traced request to "…This is to d…" and the 4,000-char progress cap
# dropped the end of long prompts, so a dead mission could not be replayed.
describe PWN::Log::Log do
  include_context 'pwn tmp sandbox'

  before do
    allow(Dir).to receive(:home).and_return(File.join(@tmp, 'home'))
    FileUtils.mkdir_p(File.join(Dir.home, '.pwn'))
  end

  after do
    described_class.stop_debug
  end

  it 'writes progress lines and traced arguments whole, redacting secrets but never shortening them' do
    path = described_class.start_debug(
      tee: StringIO.new,
      path: "#{@tmp}/pwn-ai-DEBUG-#{Process.pid}-whole.log",
      trace: true
    )
    request = "Exhaustively analyze the fixture target. #{'This is to document every finding in full. ' * 200}END-OF-REQUEST"
    described_class.progress(msg: "Loop.run start request=#{request}", which_self: PWN::AI::Agent::Loop)
    PWN::AI::Agent::Loop.send(
      :debug_msgs_line,
      messages: [{ role: 'user', content: request }],
      argv: "curl -sS -i http://127.0.0.1/ #{'-H "X-Fixture: value" ' * 120}END-OF-ARGS",
      api_key: 'fixture-private-key-0123456789abcdef'
    )
    body = File.read(path)
    expect(body).to include("request=#{request}")
    expect(body.scan('END-OF-REQUEST').length).to be >= 2
    expect(body).to include('END-OF-ARGS')
    expect(body).not_to include('…', 'fixture-private-key-0123456789abcdef')
  end

  it 'logs the whole final text and bounce text instead of a snippet' do
    path = described_class.start_debug(tee: StringIO.new, path: "#{@tmp}/pwn-ai-DEBUG-#{Process.pid}-final.log")
    text = "#{'Finding paragraph. ' * 4_000}END-OF-FINAL"
    PWN::AI::Agent::Loop.send(:debug_final_text!, text: text, debug: true)
    body = File.read(path)
    expect(body).to include("final text:\n#{text}")
    expect(body).not_to include('…')
  end
end
