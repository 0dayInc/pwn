# frozen_string_literal: true

require 'spec_helper'
require 'open3'

describe 'PWN::AI::Providers' do
  let(:clients) { { Anthropic: 'anthropic', Gemini: 'gemini', Grok: 'grok', Ollama: 'ollama', OpenAI: 'open_ai', OpenWebUI: 'open_web_ui' } }

  it 'exposes the six provider clients under Providers, not directly under AI' do
    expect(PWN::AI.const_defined?(:Providers, false)).to be(true)
    expect(PWN::AI::Providers.help).to match_array(clients.keys)
    clients.each do |name, file|
      adapter = PWN::AI::Providers.const_get(name, false)
      expect(adapter.name).to eq("PWN::AI::Providers::#{name}")
      expect(adapter.method(:get_models).source_location.first).to end_with("/pwn/ai/providers/#{file}.rb")
      expect(PWN::AI.const_defined?(name, false)).to be(false)
    end
  end

  it 'preserves provider and shared autoloads when the namespace or any client is required first' do
    lib = File.expand_path('../../../../lib', __dir__)
    probe = <<~RUBY
      require ARGV.shift
      abort 'provider configuration and transport unavailable' unless defined?(PWN::Config::Env) && defined?(PWN::HTTP::TransparentBrowser)
      require 'pwn'
      abort 'missing shared model catalog' unless PWN::AI.const_defined?(:ModelCatalog, false)
      abort 'incomplete provider index' unless PWN::AI::Providers.constants(false).map(&:to_s).sort == ARGV.sort
    RUBY
    paths = ['pwn/ai/providers'] + clients.values.map { |file| "pwn/ai/providers/#{file}" }
    paths.each do |path|
      output, status = Open3.capture2e(RbConfig.ruby, '-I', lib, '-e', probe, path, *clients.keys.map(&:to_s))
      expect(status.success?).to be(true), "#{path}: #{output}"
    end
  end
end
