# frozen_string_literal: true

module PWN
  # This file, using the autoload directive loads Isolate modules
  # into memory only when they're needed. For more information, see:
  # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
  module Isolate
    autoload :Cleanroom, 'pwn/isolate/cleanroom'
    autoload :Detonate, 'pwn/isolate/detonate'

    # Display a List of Every PWN::Isolate Module

    # Author(s):: 0day Inc. <support@0dayinc.com>

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    public_class_method def self.help
      puts "USAGE:
        # Display a List of Every PWN::Isolate Module
        #{self}.authors
      "
      constants.sort
    end
  end
end
