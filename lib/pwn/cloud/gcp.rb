# frozen_string_literal: true

module PWN
  module Cloud
    # Google Cloud clients.
    module GCP
      autoload :GoogleWorkspace, 'pwn/cloud/gcp/google_workspace'
      # Author(s):: 0day Inc. <support@0dayinc.com>

      public_class_method def self.authors
        "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
      end

      public_class_method def self.help
        puts "USAGE:
          # Display author information. List Google Cloud modules.
          #{self}.authors
        "
        constants.sort
      end
    end
  end
end
