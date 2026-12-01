# frozen_string_literal: true

module PWN
  # This file, using the autoload directive loads Net modules
  # into memory only when they're needed. For more information, see:
  # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
  module Net
    autoload :Packet, 'pwn/net/packet'
    autoload :Sock, 'pwn/net/sock'
    autoload :Tor, 'pwn/net/tor'

    # Display a List of Every PWN::Net Module

    # Author(s):: 0day Inc. <support@0dayinc.com>

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    public_class_method def self.help
      puts "USAGE:
        # Display a List of Every PWN::Net Module
        #{self}.authors
      "
      constants.sort
    end
  end
end
