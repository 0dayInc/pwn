# frozen_string_literal: true

module PWN
  # This file, using the autoload directive loads Bounty modules
  # into memory only when they're needed. For more information, see:
  # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
  module Bounty
    autoload :AppCobaltIO, 'pwn/bounty/app_cobalt_io'
    autoload :BugCrowd, 'pwn/bounty/bug_crowd'
    autoload :Synack, 'pwn/bounty/synack'
    autoload :HackerOne, 'pwn/bounty/hacker_one'

    # Display a List of Every PWN::Bounty Module

    # Author(s):: 0day Inc. <support@0dayinc.com>

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    public_class_method def self.help
      puts "USAGE:
        # Display a List of Every PWN::Bounty Module
        #{self}.authors
      "
      constants.sort
    end
  end
end
