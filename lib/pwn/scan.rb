# frozen_string_literal: true

module PWN
  # This file, using the autoload directive loads Scan modules
  # into memory only when they're needed. For more information, see:
  # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
  module Scan
    autoload :BurpSuite, 'pwn/scan/burp_suite'
    autoload :NessusCloud, 'pwn/scan/nessus_cloud'
    autoload :NexposeVulnScan, 'pwn/scan/nexpose_vuln_scan'
    autoload :NmapIt, 'pwn/scan/nmap_it'
    autoload :Nuclei, 'pwn/scan/nuclei'
    autoload :OpenVAS, 'pwn/scan/openvas'
    autoload :Sqlmap, 'pwn/scan/sqlmap'
    autoload :Zaproxy, 'pwn/scan/zaproxy'

    # Display a List of Every PWN::Scan Module

    # Author(s):: 0day Inc. <support@0dayinc.com>

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    public_class_method def self.help
      puts "USAGE:
        # Display a List of Every PWN::Scan Module
        #{self}.authors
      "
      constants.sort
    end
  end
end
