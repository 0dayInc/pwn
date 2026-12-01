# frozen_string_literal: true

module PWN
  # This file, using the autoload directive loads Comms modules
  # into memory only when they're needed. For more information, see:
  # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
  module Comms
    autoload :BareSIP, 'pwn/comms/baresip'
    autoload :IRC, 'pwn/comms/irc'
    autoload :MailAgent, 'pwn/comms/mail_agent'
    autoload :SlackClient, 'pwn/comms/slack_client'
    autoload :Voice, 'pwn/comms/voice'

    # Display a List of Every PWN::Comms Module

    # Author(s):: 0day Inc. <support@0dayinc.com>

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    public_class_method def self.help
      puts "USAGE:
        # Display a List of Every PWN::Comms Module
        #{self}.authors
      "
      constants.sort
    end
  end
end
