# frozen_string_literal: true

require 'ffi'

# Top-level alias so the native bindings registered in PWN::FFI::HOMES can
# `extend PubFFI::Library` without the PWN::FFI ↔ ::FFI (gem) namespace
# collision. Every binding reuses this — define exactly once.
PubFFI = ::FFI unless defined?(PubFFI) # rubocop:disable Style/RedundantConstantBase

module PWN
  # This file, using the autoload directive loads FFI modules
  # into memory only when they're needed. For more information, see:
  # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
  #
  # Bindings under this namespace are *thin* — they attach functions from
  # already-installed system shared objects (libliquid, libvolk, libfftw3f,
  # librtlsdr, libhackrf, libSoapySDR) so PWN::Hardware::SDR::Decoder::* can run
  # MHz-rate DSP inner loops in native/SIMD code while Ruby stays in charge
  # of orchestration. Nothing here shells out; nothing here compiles at
  # `gem install` time. If a .so is missing the module still loads and
  # `.available?` returns false so callers can fall back to pure Ruby.
  module FFI
    HOMES = {
      AdalmPluto: 'PWN::Hardware::SDR::AdalmPluto',
      Capstone: 'PWN::RE::Capstone',
      DSPNative: 'PWN::Hardware::SDR::DSPNative',
      FFTW: 'PWN::Hardware::SDR::FFTW',
      HackRF: 'PWN::Hardware::SDR::HackRF',
      Keystone: 'PWN::RE::Keystone',
      Liquid: 'PWN::Hardware::SDR::Liquid',
      RTLSdr: 'PWN::Hardware::SDR::RTLSdr',
      SoapySDR: 'PWN::Hardware::SDR::SoapySDR',
      Stdio: 'PWN::Runtime::Stdio',
      Volk: 'PWN::Hardware::SDR::Volk'
    }.freeze

    # Supported Method Parameters::
    # ok = PWN::FFI.available?(
    #   mod: 'required - Symbol or Module (e.g. :Liquid or PWN::Hardware::SDR::Liquid)'
    # )

    public_class_method def self.available?(opts = {})
      mod = opts[:mod]
      if mod.is_a?(Symbol) || mod.is_a?(String)
        home = HOMES[mod.to_sym]
        mod = home ? Object.const_get(home) : const_get(mod)
      end
      mod.respond_to?(:available?) && mod.available?
    rescue NameError, LoadError
      false
    end

    # Supported Method Parameters::
    # PWN::FFI.backends
    # Returns { ModuleName => true|false } for every registered binding.

    public_class_method def self.backends
      (HOMES.keys - [:Stdio]).sort.to_h { |c| [c, available?(mod: c)] }
    end

    # Author(s):: 0day Inc. <support@0dayinc.com>

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    # Display a List of Every PWN::FFI Module

    public_class_method def self.help
      puts "USAGE:
        # Run available and return its result
        #{self}.available?(
          mod: 'required - Symbol or Module (e.g. :Liquid or PWN::Hardware::SDR::Liquid)'
        )

        # Returns { ModuleName => true|false } for every registered binding
        #{self}.backends

        # Print the AUTHOR(S) string for this module.
        #{self}.authors
      "
      constants.sort
    end
  end
end
