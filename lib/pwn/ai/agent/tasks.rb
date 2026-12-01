# frozen_string_literal: true

module PWN
  module AI
    module Agent
      # Agent jobs that call tools. These are not the tool clients.
      module Tasks
        autoload :Assembly, 'pwn/ai/agent/tasks/assembly'
        autoload :BTC, 'pwn/ai/agent/tasks/btc'
        autoload :BurpSuite, 'pwn/ai/agent/tasks/burp_suite'
        autoload :GQRX, 'pwn/ai/agent/tasks/gqrx'
        autoload :HackerOne, 'pwn/ai/agent/tasks/hacker_one'
        autoload :SAST, 'pwn/ai/agent/tasks/sast'
        autoload :TransparentBrowser, 'pwn/ai/agent/tasks/transparent_browser'
        autoload :VulnGen, 'pwn/ai/agent/tasks/vuln_gen'

        # Author(s):: 0day Inc. <support@0dayinc.com>

        public_class_method def self.authors
          "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
        end

        # Display a List of Every PWN::AI::Agent::Tasks Module

        public_class_method def self.help
          puts "USAGE:
            # Display a List of Every PWN::AI::Agent::Tasks Module
            #{self}.authors
          "
          constants.sort
        end
      end
    end
  end
end
