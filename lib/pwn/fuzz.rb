# frozen_string_literal: true

module PWN
  # This file, using the autoload directive loads Fuzz modules
  # into memory only when they're needed. For more information, see:
  # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
  module Fuzz
    autoload :AFLplusplus, 'pwn/fuzz/aflplusplus'
    autoload :Corpus, 'pwn/fuzz/corpus'
    autoload :Fuzz, 'pwn/fuzz/fuzz'

    # Display a List of Every PWN::Fuzz Module

    # Author(s):: 0day Inc. <support@0dayinc.com>

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    public_class_method def self.help
      puts "USAGE:
        # Display a List of Every PWN::Fuzz Module
        #{self}.authors
      "
      constants.sort
    end
  end
end
