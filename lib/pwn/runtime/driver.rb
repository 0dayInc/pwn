# frozen_string_literal: true

require 'optparse'

module PWN
  module Runtime
    # Used to consume options passed into PWN drivers and load PWN::Config::Env
    class Driver
      # Add OptionParser options to PWN::Config::Env
      class Parser < OptionParser
        attr_accessor :auto_opts_help,
                      :opts

        def initialize
          super("USAGE: #{File.basename($PROGRAM_NAME)} [opts]\n")
          @opts = PWN::Config::Env[:driver_opts]
          @auto_opts_help = true

          on(
            '-YPATH',
            '--pwn_env=PATH',
            '<Optional - PWN::Config::Env YAML file path (Default: ~/.pwn/pwn.yaml)>'
          ) do |o|
            @opts[:pwn_env_path] = o
          end
          on(
            '-ZPATH',
            '--pwn_dec=PATH',
            '<Optional - Out-of-Band YAML file path (Default: ~/.pwn/pwn.decryptor.yaml)>'
          ) do |o|
            @opts[:pwn_dec_path] = o
          end

          on_tail(
            '-v',
            '--version',
            'Print PWN version and exit'
          ) do
            puts PWN::VERSION
            exit 0
          end
        end

        def parse!
          super(ARGV, into: @opts)
          # puts @opts

          PWN::Config::Mgmt.refresh_env(
            pwn_env_path: @opts[:pwn_env_path],
            pwn_dec_path: @opts[:pwn_dec_path]
          )

          if @auto_opts_help && @opts.keys.join(' ') == 'pwn_env_path pwn_dec_path'
            puts self
            exit 1
          end
        end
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
          # Print the AUTHOR(S) string for this module.
          #{self}.authors
        "
        constants.sort
      end
    end
  end
end
