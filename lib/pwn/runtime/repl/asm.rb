# frozen_string_literal: true

require 'pry'

module PWN
  module Runtime
    module REPL
      # pwn-asm REPL mode.
      module ASM
        # Register Pry commands for this REPL mode.
        public_class_method def self.add_commands
          Pry::Commands.create_command 'pwn-asm' do
            description 'Initiate pwn.asm shell.'

            def process
              pi = pry_instance
              pi.config.pwn_asm = true

              # Switch to custom multi-line input (SHIFT+ENTER newline, ENTER submit) —
              # same handler pwn-ai uses; restored by `back`.
              pi.config.input = PWNMultiLineInput.new(pi)

              pi.custom_completions = proc do
                [pi.input.line_buffer]
              end

              puts '[*] MULTILINE in pwn-asm: SHIFT+ENTER (or ALT+ENTER, or trailing `\\`) inserts a newline; ENTER submits.'
            end
          end
        end

        # Author(s):: 0day Inc. <support@0dayinc.com>

        public_class_method def self.authors
          "AUTHOR(S):
            0day Inc. <support@0dayinc.com>
          "
        end

        # Resolve pwn-asm prompt colors from runtime.repl.asm.theme.
        public_class_method def self.theme(opts = {})
          configured = if opts.key?(:theme)
                         opts[:theme]
                       elsif defined?(PWN::Config::Env)
                         PWN::Config::Env.dig(:runtime, :repl, :asm, :theme)
                       end
          defaults = defined?(PWN::Config::Mgmt) ? PWN::Config::Mgmt.env_template.dig(:runtime, :repl, :asm, :theme) : {}
          PWN::Runtime::REPL.send(:resolve_theme, defaults: defaults, configured: configured)
        end

        # Readline color escapes for the pwn-asm name, marker, input, and splat.
        private_class_method def self.prompt_escapes
          colors = theme
          ansi = ->(role) { PWN::Runtime::REPL.send(:theme_ansi, name: colors[role]) }
          {
            name: "\001\e[1m\002\001\e[#{ansi.call(:prompt)}m\002",
            marker: "\001\e[#{ansi.call(:marker)}m\002",
            input: "\001\e[#{ansi.call(:input)}m\002",
            splat: "\001\e[#{ansi.call(:splat)}m\002"
          }
        end

        # Display usage for this module.

        public_class_method def self.help
          puts "USAGE:
            # Register the pwn-asm Pry command.
            #{self}.add_commands

            # Resolve pwn-asm prompt colors from runtime.repl.asm.theme.
            #{self}.theme(
              theme: 'optional - role to color-name map; unknown names keep the default'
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
