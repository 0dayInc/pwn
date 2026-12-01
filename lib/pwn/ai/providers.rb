# frozen_string_literal: true

require 'pwn'
require 'pwn/ai'

module PWN
  module AI
    # The model providers used for chat and model discovery.
    module Providers
      autoload :Anthropic, 'pwn/ai/providers/anthropic'
      autoload :Gemini, 'pwn/ai/providers/gemini'
      autoload :Grok, 'pwn/ai/providers/grok'
      autoload :Ollama, 'pwn/ai/providers/ollama'
      autoload :OpenAI, 'pwn/ai/providers/open_ai'
      autoload :OpenWebUI, 'pwn/ai/providers/open_web_ui'

      public_class_method def self.authors
        "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
      end

      public_class_method def self.help
        puts "USAGE:
          # List available model providers without loading their clients.
          #{self}.help
          # Display the authors of this module.
          #{self}.authors
        "
        constants(false).sort
      end
    end
  end
end
