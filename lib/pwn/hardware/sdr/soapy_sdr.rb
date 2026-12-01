# frozen_string_literal: true

require 'ffi'

PubFFI = ::FFI unless defined?(PubFFI) # rubocop:disable Style/RedundantConstantBase

module PWN
  module Hardware
    module SDR
      # Thin SoapySDR C-API binding (libSoapySDR). Inventory-focused first —
      # enumerate devices and report API version so Extrospection `probe_rf`
      # can list every Soapy-backed front-end (RTL-SDR, HackRF, Airspy,
      # Pluto, UHD, …) without shelling out to `SoapySDRUtil`.
      #
      # Streaming: open/configure/start_rx/read_sync/stop_rx/close for CS16
      # I/Q so PWN::Hardware::SDR::Decoder::Base.run_iq can true-air decode from ANY
      # Soapy-backed front-end. Missing lib -> .available? false, callers
      # fall back to pure Ruby / other PWN::FFI front-ends.
      module SoapySDR
        extend PubFFI::Library

        SOAPY_SDR_RX   = 1
        SOAPY_SDR_CS16 = 'CS16'

        @load_error = nil
        begin
          ffi_lib %w[SoapySDR libSoapySDR.so.0.8 libSoapySDR.so.0 libSoapySDR.so]
        rescue LoadError => e
          @load_error = e
        end

        class << self
          attr_reader :load_error
        end

        # SoapySDRKwargs is {size_t size; char** keys; char** vals;}
        class Kwargs < PubFFI::Struct
          layout :size, :size_t,
                 :keys, :pointer,
                 :vals, :pointer
        end

        unless @load_error
          attach_function :SoapySDR_getAPIVersion, [], :string
          attach_function :SoapySDR_getABIVersion, [], :string
          attach_function :SoapySDR_getLibVersion, [], :string

          # SoapySDRKwargs* SoapySDRDevice_enumerate(const SoapySDRKwargs* args, size_t* length)
          attach_function :SoapySDRDevice_enumerate,
                          %i[pointer pointer],
                          :pointer

          # void SoapySDRKwargsList_clear(SoapySDRKwargs *kwargs, size_t length)
          attach_function :SoapySDRKwargsList_clear,
                          %i[pointer size_t],
                          :void

          # SoapySDRDevice* SoapySDRDevice_make(const SoapySDRKwargs* args)
          attach_function :SoapySDRDevice_make, [:pointer], :pointer
          # SoapySDRDevice* SoapySDRDevice_makeStrArgs(const char* args)
          attach_function :SoapySDRDevice_makeStrArgs, [:string], :pointer
          attach_function :SoapySDRDevice_unmake, [:pointer], :int
          attach_function :SoapySDRDevice_getDriverKey, [:pointer], :string
          attach_function :SoapySDRDevice_getHardwareKey, [:pointer], :string

          attach_function :SoapySDRDevice_setSampleRate, %i[pointer int size_t double], :int
          attach_function :SoapySDRDevice_setFrequency,
                          %i[pointer int size_t double pointer], :int
          attach_function :SoapySDRDevice_setGain, %i[pointer int size_t double], :int
          attach_function :SoapySDRDevice_setGainMode, %i[pointer int size_t bool], :int
          attach_function :SoapySDRDevice_setBandwidth, %i[pointer int size_t double], :int

          # SoapySDR 0.8 signature: returns SoapySDRStream*
          attach_function :SoapySDRDevice_setupStream,
                          %i[pointer int string pointer size_t pointer], :pointer
          attach_function :SoapySDRDevice_activateStream,
                          %i[pointer pointer int long_long size_t], :int
          attach_function :SoapySDRDevice_readStream,
                          %i[pointer pointer pointer size_t pointer pointer long],
                          :int, blocking: true
          attach_function :SoapySDRDevice_deactivateStream,
                          %i[pointer pointer int long_long], :int
          attach_function :SoapySDRDevice_closeStream, %i[pointer pointer], :int
          attach_function :SoapySDRDevice_getStreamMTU, %i[pointer pointer], :size_t
          attach_function :SoapySDRDevice_lastError, [], :string
          # char* SoapySDRDevice_getHardwareInfo — returns freeable dict as string? skip
        end

        # Supported Method Parameters::
        # PWN::Hardware::SDR::SoapySDR.available?

        public_class_method def self.available?
          !@load_error && respond_to?(:SoapySDR_getAPIVersion, true)
        rescue StandardError
          false
        end

        # Supported Method Parameters::
        # info = PWN::Hardware::SDR::SoapySDR.info
        # Returns { available:, api:, abi:, lib: }.

        public_class_method def self.info
          return { available: false, error: @load_error&.message } unless available?

          {
            available: true,
            api: SoapySDR_getAPIVersion().to_s,
            abi: SoapySDR_getABIVersion().to_s,
            lib: SoapySDR_getLibVersion().to_s
          }
        end

        # Supported Method Parameters::
        # devices = PWN::Hardware::SDR::SoapySDR.list_devices
        # Returns Array<Hash> of keyword→value maps for every enumerated device.

        public_class_method def self.list_devices
          raise 'ERROR: libSoapySDR not available' unless available?

          len_ptr = PubFFI::MemoryPointer.new(:size_t)
          # pass NULL args → enumerate everything
          list_ptr = SoapySDRDevice_enumerate(nil, len_ptr)
          length = len_ptr.read_ulong
          return [] if list_ptr.null? || length.zero?

          results = []
          length.times do |i|
            kw = Kwargs.new(list_ptr + (i * Kwargs.size))
            h = {}
            kw[:size].times do |j|
              key = kw[:keys].get_pointer(j * PubFFI::Pointer.size)
              val = kw[:vals].get_pointer(j * PubFFI::Pointer.size)
              h[key.read_string.to_sym] = val.read_string unless key.null?
            end
            results << h
          end
          SoapySDRKwargsList_clear(list_ptr, length)
          results
        end

        # Supported Method Parameters::
        # dev = PWN::Hardware::SDR::SoapySDR.make(args: 'driver=rtlsdr')
        # Returns opaque pointer (SoapySDRDevice*) or raises.
        # ALWAYS pair with .unmake.

        public_class_method def self.make(opts = {})
          raise 'ERROR: libSoapySDR not available' unless available?

          args = opts[:args].to_s
          dev = SoapySDRDevice_makeStrArgs(args)
          raise "ERROR: SoapySDRDevice_makeStrArgs(#{args.inspect}) returned NULL" if dev.null?

          dev
        end

        # Supported Method Parameters::
        # PWN::Hardware::SDR::SoapySDR.unmake(device: pointer)

        public_class_method def self.unmake(opts = {})
          dev = opts[:device]
          return unless dev && !dev.null?

          SoapySDRDevice_unmake(dev)
          nil
        end

        # Supported Method Parameters::
        # meta = PWN::Hardware::SDR::SoapySDR.device_keys(device: pointer)
        # Returns { driver:, hardware: }.

        public_class_method def self.device_keys(opts = {})
          dev = opts[:device]
          raise 'ERROR: :device required' if dev.nil? || dev.null?

          {
            driver: SoapySDRDevice_getDriverKey(dev).to_s,
            hardware: SoapySDRDevice_getHardwareKey(dev).to_s
          }
        end
        # Supported Method Parameters::
        # h = PWN::Hardware::SDR::SoapySDR.open(
        #   args:    'optional - Soapy args string, e.g. "driver=rtlsdr"',
        #   channel: 'optional - RX channel (default 0)'
        # )
        # Convenience wrapper around .make; returns { device:, channel: }.

        public_class_method def self.open(opts = {})
          args = opts[:args].to_s
          args = list_devices.first&.map { |k, v| "#{k}=#{v}" }&.join(',').to_s if args.empty?
          raise 'ERROR: no SoapySDR devices found' if args.empty?

          { device: make(args: args), args: args, channel: (opts[:channel] || 0).to_i }
        end

        # Supported Method Parameters::
        # PWN::Hardware::SDR::SoapySDR.configure(
        #   handle:   'required - from .open',
        #   freq_hz:  'required - center frequency Hz',
        #   rate_hz:  'optional - sample rate Hz (default 2_048_000)',
        #   gain_db:  'optional - overall gain dB (default AGC on)',
        #   bw_hz:    'optional - baseband filter BW Hz'
        # )

        public_class_method def self.configure(opts = {}) # rubocop:disable Naming/PredicateMethod
          h = opts[:handle]
          raise 'ERROR: :handle required (from .open)' unless h.is_a?(Hash) && h[:device]

          dev  = h[:device]
          ch   = h[:channel]
          rate = (opts[:rate_hz] || 2_048_000).to_f
          freq = opts[:freq_hz].to_f
          check = lambda do |operation, *args|
            rc = public_send(operation, dev, SOAPY_SDR_RX, ch, *args)
            raise "ERROR: #{operation} rc=#{rc}" unless rc.zero?
          end
          check.call(:SoapySDRDevice_setSampleRate, rate)
          check.call(:SoapySDRDevice_setFrequency, freq, nil)
          if opts[:gain_db]
            check.call(:SoapySDRDevice_setGainMode, false)
            check.call(:SoapySDRDevice_setGain, opts[:gain_db].to_f)
          else
            check.call(:SoapySDRDevice_setGainMode, true)
          end
          check.call(:SoapySDRDevice_setBandwidth, opts[:bw_hz].to_f) if opts[:bw_hz]
          h[:rate_hz] = rate.to_i
          h[:freq_hz] = freq.to_i
          true
        end

        # Supported Method Parameters::
        # PWN::Hardware::SDR::SoapySDR.start_rx(
        #   handle:  'required - from .open',
        #   samples: 'optional - MTU / read block size (default 65536)'
        # )
        # Sets up + activates a CS16 RX stream. Extends handle in place.

        public_class_method def self.start_rx(opts = {})
          h = opts[:handle]
          raise 'ERROR: :handle required (from .open)' unless h.is_a?(Hash) && h[:device]

          dev = h[:device]
          ch  = h[:channel]
          chan_ptr = PubFFI::MemoryPointer.new(:size_t, 1)
          chan_ptr.write_ulong(ch)
          stream = SoapySDRDevice_setupStream(dev, SOAPY_SDR_RX, SOAPY_SDR_CS16, chan_ptr, 1, nil)
          raise "ERROR: setupStream failed: #{SoapySDRDevice_lastError()}" if stream.nil? || stream.null?

          rc = SoapySDRDevice_activateStream(dev, stream, 0, 0, 0)
          if rc.nonzero?
            error = "ERROR: activateStream rc=#{rc}: #{SoapySDRDevice_lastError()}"
            SoapySDRDevice_closeStream(dev, stream)
            raise error
          end

          mtu   = SoapySDRDevice_getStreamMTU(dev, stream)
          elems = (opts[:samples] || (mtu.positive? ? mtu : 65_536)).to_i
          # CS16 = 2x int16 per sample = 4 bytes per element
          buf   = PubFFI::MemoryPointer.new(:int8, elems * 4)
          buffs = PubFFI::MemoryPointer.new(:pointer, 1)
          buffs.write_pointer(buf)
          h.merge!(
            stream: stream, buf: buf, buffs: buffs, elems: elems,
            flags_p: PubFFI::MemoryPointer.new(:int),
            time_p: PubFFI::MemoryPointer.new(:long_long),
            format: :cs16
          )
          h
        end

        # Supported Method Parameters::
        # data = PWN::Hardware::SDR::SoapySDR.read_sync(
        #   handle:     'required - from .start_rx',
        #   timeout_us: 'optional - microseconds (default 1_000_000)'
        # )
        # Returns all samples read as cs16le I/Q, or nil on timeout/no samples.
        # Other native errors raise. Overflow increments handle[:overruns]; the
        # hardware lost-sample count is unknown. Callers must not bridge the gap.
        # Serialize read/stop/close for this stream (driver thread safety varies).

        public_class_method def self.read_sync(opts = {})
          h = opts[:handle]
          raise 'ERROR: :handle required (from .start_rx)' unless h.is_a?(Hash) && h[:stream]

          to = (opts[:timeout_us] || 1_000_000).to_i
          n = SoapySDRDevice_readStream(
            h[:device], h[:stream], h[:buffs], h[:elems], h[:flags_p], h[:time_p], to
          )
          return nil if n.zero? || n == -1 # SOAPY_SDR_TIMEOUT

          if n == -4 # SOAPY_SDR_OVERFLOW; lost sample count is unknown
            h[:overruns] = h.fetch(:overruns, 0) + 1
            raise 'ERROR: SoapySDR RX overrun rc=-4: IQ continuity lost'
          end
          raise "ERROR: SoapySDR readStream rc=#{n}" if n.negative?
          raise "ERROR: SoapySDR invalid read length #{n}" if n > h[:elems]

          h[:buf].read_bytes(n * 4)
        end

        # Supported Method Parameters::
        # PWN::Hardware::SDR::SoapySDR.stop_rx(handle: h)

        public_class_method def self.stop_rx(opts = {})
          h = opts[:handle]
          return unless h.is_a?(Hash) && h[:stream]

          deactivate_rc = SoapySDRDevice_deactivateStream(h[:device], h[:stream], 0, 0)
          close_rc = SoapySDRDevice_closeStream(h[:device], h[:stream])
          raise "ERROR: closeStream rc=#{close_rc}" unless close_rc.zero?

          h[:stream] = nil
          raise "ERROR: deactivateStream rc=#{deactivate_rc}" unless deactivate_rc.zero?

          nil
        end

        # Supported Method Parameters::
        # PWN::Hardware::SDR::SoapySDR.close(handle: h)

        public_class_method def self.close(opts = {})
          h = opts[:handle]
          return unmake(device: opts[:device]) if opts[:device]
          return unless h.is_a?(Hash) && h[:device]

          stop_rx(handle: h) if h[:stream]
          unmake(device: h[:device])
          h[:device] = nil
          nil
        end

        # Author(s):: 0day Inc. <support@0dayinc.com>

        public_class_method def self.authors
          "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
        end

        # Display Usage for this Module

        public_class_method def self.help
          puts "USAGE:
            # Run available and return its result
            #{self}.available?

            # Run info and return its result
            #{self}.info

            # Run list devices and return its result
            #{self}.list_devices

            # Run make and return its result
            #{self}.make(
              args: 'required - args value consumed by #make'
            )

            # Run unmake and return its result
            #{self}.unmake(
              device: 'optional - device value consumed by #unmake'
            )

            # Run device keys and return its result
            #{self}.device_keys(
              device: 'required - device value consumed by #device_keys'
            )

            # Open a session or connection and return a handle.
            #{self}.open(
              args: 'optional - Soapy args string, e.g. driver=rtlsdr',
              channel: 'optional - RX channel (default 0)'
            )

            # Run configure and return its result
            #{self}.configure(
              handle: 'required - from .open',
              freq_hz: 'required - center frequency Hz',
              rate_hz: 'optional - sample rate Hz (default 2_048_000)',
              gain_db: 'optional - overall gain dB (default AGC on)',
              bw_hz: 'optional - baseband filter BW Hz'
            )

            # Sets up + activates a CS16 RX stream. Extends handle in place
            #{self}.start_rx(
              handle: 'required - from .open',
              samples: 'optional - MTU / read block size (default 65536)'
            )

            # Run read sync and return its result
            #{self}.read_sync(
              handle: 'required - from .start_rx',
              timeout_us: 'optional - microseconds (default 1_000_000)'
            )

            # Run stop rx and return its result
            #{self}.stop_rx(
              handle: 'optional - handle value consumed by #stop_rx'
            )

            # Close a session previously returned by #open.
            #{self}.close(
              handle: 'optional - handle value consumed by #close',
              device: 'optional - device value consumed by #close'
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
