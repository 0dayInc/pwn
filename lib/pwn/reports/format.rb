# frozen_string_literal: true

module PWN
  module Reports
    # Report serializers.
    module Format
      autoload :CSV, 'pwn/reports/format/csv'
      autoload :HTML, 'pwn/reports/format/html'
      autoload :HTMLFooter, 'pwn/reports/format/html_footer'
      autoload :HTMLHeader, 'pwn/reports/format/html_header'
      autoload :JSON, 'pwn/reports/format/json'
      autoload :Markdown, 'pwn/reports/format/markdown'
      autoload :PDF, 'pwn/reports/format/pdf'
      autoload :SARIF, 'pwn/reports/format/sarif'
      autoload :XML, 'pwn/reports/format/xml'

      # Author(s):: 0day Inc. <support@0dayinc.com>

      public_class_method def self.authors
        "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
      end

      # Display a List of Every PWN::Reports::Format Module

      public_class_method def self.help
        puts "USAGE:
          # Display a List of Every PWN::Reports::Format Module
          #{self}.authors
        "
        constants.sort
      end
    end
  end
end
