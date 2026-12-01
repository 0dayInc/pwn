# frozen_string_literal: true

module PWN
  # Cloud provider namespaces. Service clients live under the provider module.
  module Cloud
    autoload :AWS, 'pwn/cloud/aws'
    autoload :Azure, 'pwn/cloud/azure'
    autoload :GCP, 'pwn/cloud/gcp'

    # Display a List of Every PWN::Cloud Module

    # Author(s):: 0day Inc. <support@0dayinc.com>

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    public_class_method def self.help
      puts "USAGE:
        # Display a List of Every PWN::Cloud Module
        #{self}.authors
      "
      constants.sort
    end
  end
end
