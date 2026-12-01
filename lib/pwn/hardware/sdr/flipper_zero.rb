# frozen_string_literal: true

module PWN
  module Hardware
    module SDR
      # This plugin is used for interacting with Bus Pirate v3.6
      # This plugin may be compatible with other versions, however,
      # has not been tested with anything other than v3.6.
      module FlipperZero
        # Supported Method Parameters::
        # PWN::Hardware::SDR::FlipperZero.connect_via_screen(
        #   block_dev: 'optional - serial block device path (defaults to /dev/ttyACM0)'
        # )

        public_class_method def self.connect_via_screen(opts = {})
          block_dev = opts.fetch(:block_dev, '/dev/ttyACM0')
          raise ArgumentError, 'Invalid serial block device' unless block_dev.is_a?(String) && File.exist?(block_dev)

          screen_bin = '/usr/bin/screen'
          raise "ERROR: #{screen_bin} not found." unless File.exist?(screen_bin)

          system(
            screen_bin,
            block_dev,
            '115200',
            '8',
            'N',
            '1'
          )
        rescue StandardError => e
          raise e
        end

        # Supported Method Parameters::
        # flipper_zero_obj = PWN::Hardware::SDR::FlipperZero.connect(
        #   block_dev: 'optional serial block device path (defaults to /dev/ttyACM0)',
        #   baud: 'optional (defaults to 9600)',
        #   data_bits: 'optional (defaults to 8)',
        #   stop_bits: 'optional (defaults to 1)',
        #   parity: 'optional - :even||:odd|:none (defaults to :none)'
        # )

        public_class_method def self.connect(opts = {})
          PWN::Hardware::Serial.connect(opts)
        rescue StandardError => e
          disconnect(flipper_zero_obj: opts[:flipper_zero_obj]) unless opts[:flipper_zero_obj].nil?
          raise e
        end

        # Supported Method Parameters::
        # response = PWN::Hardware::SDR::FlipperZero.request(
        #   flipper_zero_obj: 'required - flipper_zero_obj returned from #connect method',
        #   payload: 'optional - payload to send to the device (defaults to help)'
        # )
        public_class_method def self.request(opts = {})
          serial_obj = opts[:flipper_zero_obj]
          payload = opts[:payload] ||= 'help'
          payload = "#{payload}\r\n"

          PWN::Hardware::Serial.request(
            serial_obj: serial_obj,
            payload: payload
          )
          sleep 0.1
          response = PWN::Hardware::Serial.dump_session_data(serial_obj: serial_obj)
          puts response.join
          PWN::Hardware::Serial.flush_session_data(serial_obj: serial_obj)

          response
        rescue StandardError => e
          disconnect(flipper_zero_obj: opts[:flipper_zero_obj]) unless opts[:flipper_zero_obj].nil?
          raise e
        end

        # Supported Method Parameters::
        # PWN::Hardware::SDR::FlipperZero.disconnect(
        #   flipper_zero_obj: 'required - flipper_zero_obj returned from #connect method'
        # )

        public_class_method def self.disconnect(opts = {})
          PWN::Hardware::Serial.disconnect(
            serial_obj: opts[:flipper_zero_obj]
          )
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
            # Run connect via screen and return its result
            #{self}.connect_via_screen(
              block_dev: 'optional - serial block device path (defaults to /dev/ttyACM0)'
            )

            # Run connect and return its result
            #{self}.connect(
              block_dev: 'optional - optional serial block device path (defaults to /dev/ttyACM0)',
              baud: 'optional - optional (defaults to 9600)',
              data_bits: 'optional - optional (defaults to 8)',
              stop_bits: 'optional - optional (defaults to 1)',
              parity: 'optional - :even||:odd|:none (defaults to :none)',
              flipper_zero_obj: 'optional - flipper zero obj value consumed by #connect'
            )

            # Run request and return its result
            #{self}.request(
              flipper_zero_obj: 'required - flipper_zero_obj returned from #connect method',
              payload: 'optional - payload to send to the device (defaults to help)'
            )

            # Run disconnect and return its result
            #{self}.disconnect(
              flipper_zero_obj: 'required - flipper_zero_obj returned from #connect method'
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
