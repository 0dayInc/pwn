# frozen_string_literal: true

require 'aws-sdk'

module PWN
  module Cloud
    module AWS
      # This module provides a client for making API requests to AWS Directory Service.
      module DirectoryService
        @@logger = PWN::Log::PWNLogger.create

        # Supported Method Parameters::
        # PWN::Cloud::AWS::DirectoryService.connect(
        #   region: 'required - region name to connect (eu-west-1, ap-southeast-1, ap-southeast-2, eu-central-1, ap-northeast-2, ap-northeast-1, us-east-1, sa-east-1, us-west-1, us-west-2)',
        #   access_key_id: 'required - Use AWS STS for best privacy (i.e. temporary access key id)',
        #   secret_access_key: 'required - Use AWS STS for best privacy (i.e. temporary secret access key',
        #   sts_session_token: 'optional - Temporary token returned by STS client for best privacy'
        # )

        public_class_method def self.connect(opts = {})
          region = opts[:region].to_s.scrub.chomp.strip
          access_key_id = opts[:access_key_id].to_s.scrub.chomp.strip
          secret_access_key = opts[:secret_access_key].to_s.scrub.chomp.strip
          sts_session_token = opts[:sts_session_token].to_s.scrub.chomp.strip

          @@logger.info('Connecting to AWS DirectoryService...')
          if sts_session_token == ''
            directory_service_obj = Aws::DirectoryService::Client.new(
              region: region,
              access_key_id: access_key_id,
              secret_access_key: secret_access_key
            )
          else
            directory_service_obj = Aws::DirectoryService::Client.new(
              region: region,
              access_key_id: access_key_id,
              secret_access_key: secret_access_key,
              session_token: sts_session_token
            )
          end
          @@logger.info("complete.\n")

          directory_service_obj
        rescue StandardError => e
          raise e
        end

        # Supported Method Parameters::
        # PWN::Cloud::AWS::DirectoryService.disconnect(
        #   directory_service_obj: 'required - directory_service_obj returned from #connect method'
        # )

        public_class_method def self.disconnect(opts = {})
          directory_service_obj = opts[:directory_service_obj]
          @@logger.info('Disconnecting...')
          directory_service_obj = nil
          @@logger.info("complete.\n")

          directory_service_obj
        rescue StandardError => e
          raise e
        end

        # Author(s):: 0day Inc. <support@0dayinc.com>

        public_class_method def self.authors
          "AUTHOR(S):
            0day Inc. <support@0dayinc.com>
          "
        end

        # Display Usage for this Module

        public_class_method def self.help
          puts "USAGE:
            # Run connect and return its result
            #{self}.connect(
              region: 'required - region name to connect (eu-west-1, ap-southeast-1, ap-southeast-2, eu-central-1, ap-northeast-2, ap-northeast-1, us-east-1, sa-east-1, us-west-1, us-west-2)',
              access_key_id: 'required - Use AWS STS for best privacy (i.e. temporary access key id)',
              secret_access_key: 'required - Use AWS STS for best privacy (i.e. temporary secret access key',
              sts_session_token: 'optional - Temporary token returned by STS client for best privacy'
            )

            # Run disconnect and return its result
            #{self}.disconnect(
              directory_service_obj: 'required - directory_service_obj returned from #connect method'
            )

            # Print the AUTHOR(S) string for this module.
            #{self}.authors
          "
          constants.sort
        end
      end
    end
  end
end
