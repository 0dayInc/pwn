# frozen_string_literal: true

module PWN
  # This file, using the autoload directive loads Hardware modules
  # into memory only when they're needed. For more information, see:
  # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
  module Hardware
    autoload :Android, 'pwn/hardware/android'
    autoload :BusPirate, 'pwn/hardware/bus_pirate'
    autoload :MSR206, 'pwn/hardware/msr206'
    autoload :SDR, 'pwn/hardware/sdr'
    autoload :Serial, 'pwn/hardware/serial'

    # Display a List of Every PWN::Hardware Module

    # Author(s):: 0day Inc. <support@0dayinc.com>

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    public_class_method def self.help
      puts "USAGE:
        # Display a List of Every PWN::Hardware Module
        #{self}.authors
      "
      constants.sort
    end
  end
end
