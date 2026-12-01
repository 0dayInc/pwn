# frozen_string_literal: true

module PWN
  module Hardware
    # This file, using the autoload directive loads SDR modules
    # into memory only when they're needed. For more information, see:
    # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
    module SDR
      autoload :Decoder, 'pwn/hardware/sdr/decoder'
      autoload :FlipperZero, 'pwn/hardware/sdr/flipper_zero'
      autoload :FrequencyAllocation, 'pwn/hardware/sdr/frequency_allocation'
      autoload :GQRX, 'pwn/hardware/sdr/gqrx'
      autoload :RFIDler, 'pwn/hardware/sdr/rfidler'
      autoload :SonMicroRFID, 'pwn/hardware/sdr/son_micro_rfid'
      autoload :AdalmPluto, 'pwn/hardware/sdr/adalm_pluto'
      autoload :DSPNative, 'pwn/hardware/sdr/dsp_native'
      autoload :FFTW, 'pwn/hardware/sdr/fftw'
      autoload :HackRF, 'pwn/hardware/sdr/hack_rf'
      autoload :Liquid, 'pwn/hardware/sdr/liquid'
      autoload :RTLSdr, 'pwn/hardware/sdr/rtl_sdr'
      autoload :SoapySDR, 'pwn/hardware/sdr/soapy_sdr'
      autoload :Volk, 'pwn/hardware/sdr/volk'

      # Supported Method Parameters::
      # PWN::Hardware::SDR.hz_to_s(
      #   freq: 'required - frequency in Hz (Integer or String)'
      # )
      public_class_method def self.hz_to_s(opts = {})
        freq = opts[:freq]
        str_hz = freq.to_s
        # Nuke leading zeros
        # E.g., 002450000000 -> 2450000000
        str_hz = str_hz.sub(/^0+(?=\d)/, '') unless str_hz == '0'
        # Insert dots every 3 digits from the right
        str_hz.reverse.scan(/.{1,3}/).join('.').reverse
      end

      # Supported Method Parameters::
      # PWN::Hardware::SDR.hz_to_i(
      #   freq: 'required - frequency string (e.g. "2.450.000.000")'
      # )
      public_class_method def self.hz_to_i(opts = {})
        freq = opts[:freq]
        freq.to_s.gsub('.', '').to_i
      end

      # Display a List of Every PWN::AI Module

      # Author(s):: 0day Inc. <support@0dayinc.com>

      public_class_method def self.authors
        "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
      end

      public_class_method def self.help
        puts "USAGE:
          # Run hz to s and return its result
          #{self}.hz_to_s(
            freq: 'required - frequency in Hz (Integer or String)'
          )

          # Run hz to i and return its result
          #{self}.hz_to_i(
            freq: 'required - frequency string (e.g. 2.450.000.000)'
          )

          # Display a List of Every PWN::AI Module
          #{self}.authors
        "
        constants.sort
      end
    end
  end
end
