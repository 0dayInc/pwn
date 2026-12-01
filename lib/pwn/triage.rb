# frozen_string_literal: true

module PWN
  # This file, using the autoload directive loads Triage modules
  # into memory only when they're needed. For more information, see:
  # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
  module Triage
    autoload :DefectDojo, 'pwn/triage/defect_dojo'
    autoload :Findings, 'pwn/triage/findings'
    autoload :JiraDataCenter, 'pwn/triage/jira_data_center'

    # Display a List of Every PWN::Triage Module

    # Author(s):: 0day Inc. <support@0dayinc.com>

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    public_class_method def self.help
      puts "USAGE:
        # Display a List of Every PWN::Triage Module
        #{self}.authors
      "
      constants.sort
    end
  end
end
