# frozen_string_literal: true

module PWN
  # Supply-chain and image scanners.
  module SBOM
    autoload :BlackDuckBinaryAnalysis, 'pwn/sbom/black_duck_binary_analysis'
    autoload :K8s, 'pwn/sbom/k8s'
    autoload :SBOM, 'pwn/sbom/sbom'

    # Author(s):: 0day Inc. <support@0dayinc.com>

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    # Display a List of Every PWN::SBOM Module

    public_class_method def self.help
      puts "USAGE:
        # Display a List of Every PWN::SBOM Module
        #{self}.authors
      "
      constants.sort
    end
  end
end
