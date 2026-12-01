# frozen_string_literal: true

module PWN
  module AI
    module Agent
      # Lesson store for the agent.
      module Learning
        autoload :Curriculum, 'pwn/ai/agent/learning/curriculum'
        autoload :Learning, 'pwn/ai/agent/learning/learning'
        autoload :Mistakes, 'pwn/ai/agent/learning/mistakes'
        autoload :Reflect, 'pwn/ai/agent/learning/reflect'
        autoload :Reward, 'pwn/ai/agent/learning/reward'

        # Author(s):: 0day Inc. <support@0dayinc.com>

        public_class_method def self.authors
          "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
        end

        # Display a List of Every PWN::AI::Agent::Learning Module

        public_class_method def self.help
          puts "USAGE:
            # Display a List of Every PWN::AI::Agent::Learning Module
            #{self}.authors
          "
          constants.sort
        end
      end
    end
  end
end
