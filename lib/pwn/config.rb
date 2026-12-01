# frozen_string_literal: true

require 'pwn'

module PWN
  # Operator configuration, recovery copies, and the loaded settings.
  module Config
    autoload :Backup, 'pwn/config/backup'
    autoload :Env, 'pwn/config/env'
    autoload :Migrate, 'pwn/config/migrate'
    autoload :Mgmt, 'pwn/config/mgmt'

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    public_class_method def self.help
      puts "USAGE:
        # List configuration modules without loading their implementations.
        #{self}.help
        # Display the authors of this module.
        #{self}.authors
      "
      constants(false).sort
    end
  end
end
