# frozen_string_literal: true

module PWN
  # This file, using the autoload directive loads Recon modules
  # into memory only when they're needed. For more information, see:
  # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
  module Recon
    autoload :Bing, 'pwn/recon/bing'
    autoload :Checkip, 'pwn/recon/checkip'
    autoload :Duckduckgo, 'pwn/recon/duckduckgo'
    autoload :Google, 'pwn/recon/google'
    autoload :Torch, 'pwn/recon/torch'
    autoload :WaybackMachine, 'pwn/recon/wayback_machine'
    autoload :Httpx, 'pwn/recon/httpx'
    autoload :Hunter, 'pwn/recon/hunter'
    autoload :IPInfo, 'pwn/recon/ip_info'
    autoload :Recon, 'pwn/recon/recon'
    autoload :Shodan, 'pwn/recon/shodan'

    # Display a List of Every PWN::Recon Module

    # Author(s):: 0day Inc. <support@0dayinc.com>

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    public_class_method def self.help
      puts "USAGE:
        # Display a List of Every PWN::Recon Module
        #{self}.authors
      "
      constants.sort
    end
  end
end
