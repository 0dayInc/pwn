# frozen_string_literal: true

module PWN
  # This file, using the autoload directive loads RE modules
  # into memory only when they're needed. For more information, see:
  # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
  module RE
    autoload :Assembly, 'pwn/re/assembly'
    autoload :BinWorkspace, 'pwn/re/bin_workspace'
    autoload :BinaryAnalysis, 'pwn/re/binary_analysis'
    autoload :BinaryParser, 'pwn/re/binary_parser'
    autoload :Debugger, 'pwn/re/debugger'
    autoload :Emulator, 'pwn/re/emulator'
    autoload :ExploitDev, 'pwn/re/exploit_dev'
    autoload :Frida, 'pwn/re/frida'
    autoload :GDB, 'pwn/re/gdb'
    autoload :GDBMI, 'pwn/re/gdbmi'
    autoload :GDBMi, 'pwn/re/gdbmi'
    autoload :Ghidra, 'pwn/re/ghidra'
    autoload :GhidraHeadless, 'pwn/re/ghidra_headless'
    autoload :ProcessTube, 'pwn/re/process_tube'
    autoload :REDB, 'pwn/re/redb'
    autoload :ROP, 'pwn/re/rop'
    autoload :Radare2, 'pwn/re/radare2'
    autoload :Volatility, 'pwn/re/volatility'
    autoload :XXD, 'pwn/re/xxd'
    autoload :Capstone, 'pwn/re/capstone'
    autoload :Keystone, 'pwn/re/keystone'

    # Display a List of Every PWN::RE Module

    # Author(s):: 0day Inc. <support@0dayinc.com>

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    public_class_method def self.help
      puts "USAGE:
        # Display a List of Every PWN::RE Module
        #{self}.authors
      "
      constants.sort
    end
  end
end
