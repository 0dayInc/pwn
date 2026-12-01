# frozen_string_literal: true

require 'json'

module PWN
  module Reports
    module Format
      # Generic JSON report writer for pentest / findings payloads.
      module JSON
        public_class_method def self.generate(opts = {})
          out = PWN::Reports.resolve_path(opts.merge(ext: 'json'))
          payload = PWN::Reports.package_evidence(payload: PWN::Reports.report_payload(opts), path: out)
          File.write(
            out,
            ::JSON.pretty_generate(
              'title' => payload[:title],
              'executive_summary' => payload[:executive_summary],
              'priorities' => payload[:priorities],
              'findings' => payload[:findings],
              'attack_chains' => payload[:attack_chains]
            )
          )
          out
        end

        public_class_method def self.authors
          "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
        end

        public_class_method def self.help
          puts "USAGE:
            # Run generate and return its result
            #{self}.generate

            # Print the AUTHOR(S) string for this module.
            #{self}.authors
          "
          constants.sort
        end
      end
    end
  end
end
