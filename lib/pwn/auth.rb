# frozen_string_literal: true

module PWN
  # This file, using the autoload directive loads Auth modules
  # into memory only when they're needed. For more information, see:
  # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
  module Auth
    autoload :Prompt, 'pwn/auth/prompt'
    autoload :BasicAuth, 'pwn/auth/basic_auth'
    autoload :OAuth2, 'pwn/auth/oauth2'
    autoload :YubiKey, 'pwn/auth/yubikey'

    # Display a List of Every PWN::Auth Module

    # Author(s):: 0day Inc. <support@0dayinc.com>

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    public_class_method def self.help
      puts "USAGE:
        # Display a List of Every PWN::Auth Module
        #{self}.authors
      "
      constants.sort
    end
  end
end
