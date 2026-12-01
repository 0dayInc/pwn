# frozen_string_literal: true

module PWN
  module Hardware
    # This file, using the autoload directive loads SDR modules
    # into memory only when they're needed. For more information, see:
    # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
    module SDR
      # Decoder namespace for SDR signals. Every child module exposes a
      # uniform `.decode(freq_obj:)` entry point (see PWN::Hardware::SDR::Decoder::Base)
      # so PWN::Hardware::SDR::GQRX can dispatch on a `decoder:` key from
      # PWN::Hardware::SDR::FrequencyAllocation.band_plans.
      #
      # 100 % ruby-native — no decoder in this namespace shells out to an
      # external binary. Three pipelines (Base):
      #   run_native   — GQRX 48 kHz audio tap (POCSAG/FLEX/Morse/RTTY/APT/Pager)
      #   run_iq       — true-air I/Q via PWN::FFI::{RTLSdr,AdalmPluto,HackRF}
      #                  or a .cu8/.cs16 capture file; all modules use this when
      #                  hardware/file is present (ADS-B fully slices Mode-S PPM)
      #   run_detector — energy/burst characterizer fallback when no I/Q source
      module Decoder
        autoload :ADSB,      'pwn/hardware/sdr/decoder/adsb'
        autoload :APT,       'pwn/hardware/sdr/decoder/apt'
        autoload :Base,      'pwn/hardware/sdr/decoder/base'
        autoload :Bluetooth, 'pwn/hardware/sdr/decoder/bluetooth'
        autoload :DECT,      'pwn/hardware/sdr/decoder/dect'
        autoload :DSP,       'pwn/hardware/sdr/decoder/dsp'
        autoload :Flex,      'pwn/hardware/sdr/decoder/flex'
        autoload :GPS,       'pwn/hardware/sdr/decoder/gps'
        autoload :GSM,       'pwn/hardware/sdr/decoder/gsm'
        autoload :Iridium,   'pwn/hardware/sdr/decoder/iridium'
        autoload :LTE,       'pwn/hardware/sdr/decoder/lte'
        autoload :LoRa,      'pwn/hardware/sdr/decoder/lora'
        autoload :Morse,     'pwn/hardware/sdr/decoder/morse'
        autoload :P25,       'pwn/hardware/sdr/decoder/p25'
        autoload :POCSAG,    'pwn/hardware/sdr/decoder/pocsag'
        autoload :Pager,     'pwn/hardware/sdr/decoder/pager'
        autoload :RDS,       'pwn/hardware/sdr/decoder/rds'
        autoload :RFID,      'pwn/hardware/sdr/decoder/rfid'
        autoload :RTL433,    'pwn/hardware/sdr/decoder/rtl433'
        autoload :RTTY,      'pwn/hardware/sdr/decoder/rtty'
        autoload :Tempest,   'pwn/hardware/sdr/decoder/tempest'
        autoload :WiFi,      'pwn/hardware/sdr/decoder/wifi'
        autoload :ZigBee,    'pwn/hardware/sdr/decoder/zigbee'

        # symbol → module map. Keys are what a band_plan's :decoder value (or
        # PWN::Hardware::SDR::GQRX.init_freq's decoder: kwarg) may be set to.
        REGISTRY = {
          adsb: :ADSB,
          apt: :APT,
          bluetooth: :Bluetooth,
          dect: :DECT,
          flex: :Flex,
          gprs: :GSM,
          gps: :GPS,
          gsm: :GSM,
          iridium: :Iridium,
          ism: :RTL433,
          keyfob: :RTL433,
          lora: :LoRa,
          lte: :LTE,
          morse: :Morse,
          p25: :P25,
          pager: :Pager,
          pocsag: :POCSAG,
          rds: :RDS,
          rfid: :RFID,
          rtl433: :RTL433,
          rtty: :RTTY,
          tempest: :Tempest,
          wifi: :WiFi,
          zigbee: :ZigBee
        }.freeze

        # Supported Method Parameters::
        # mod = PWN::Hardware::SDR::Decoder.resolve(
        #   decoder: 'required - Symbol/String key from REGISTRY (e.g. :pocsag)'
        # )

        public_class_method def self.resolve(opts = {})
          key = opts[:decoder].to_s.downcase.to_sym
          const = REGISTRY[key]
          raise "ERROR: Unknown decoder key #{key.inspect}. Supported: #{REGISTRY.keys.sort.join(', ')}" unless const

          const_get(const)
        end

        # Author(s):: 0day Inc. <support@0dayinc.com>

        public_class_method def self.authors
          "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
        end

        # Display a List of Every PWN::Hardware::SDR::Decoder Module

        public_class_method def self.help
          puts "USAGE:
            # Run resolve and return its result
            #{self}.resolve(
              decoder: 'required - Symbol/String key from REGISTRY (e.g. :pocsag)'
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
