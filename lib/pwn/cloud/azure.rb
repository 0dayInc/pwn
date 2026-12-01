# frozen_string_literal: true

module PWN
  module Cloud
    # Microsoft Azure enumeration namespace. No service modules are loaded yet.
    module Azure
      # Author(s):: 0day Inc. <support@0dayinc.com>

      public_class_method def self.authors
        "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
      end

      public_class_method def self.help
        puts "USAGE:
          # Display author information. Service modules are not loaded yet.
          #{self}.authors
        "
        constants.sort
      end
    end
  end
end
