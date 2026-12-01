# frozen_string_literal: true

module PWN
  # This file, using the autoload directive loads Runtime modules
  # into memory only when they're needed. For more information, see:
  # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
  module Runtime
    autoload :ArtifactRegistry, 'pwn/runtime/artifact_registry'
    autoload :Char, 'pwn/runtime/char'
    autoload :DetectOS, 'pwn/runtime/detect_os'
    autoload :Driver, 'pwn/runtime/driver'
    autoload :FileFu, 'pwn/runtime/file_fu'
    autoload :Fingerprint, 'pwn/runtime/fingerprint'
    autoload :Jobs, 'pwn/runtime/jobs'
    autoload :MethodCatalog, 'pwn/runtime/method_catalog'
    autoload :MonkeyPatch, 'pwn/runtime/monkey_patch'
    autoload :PS, 'pwn/runtime/ps'
    autoload :PreflightChecker, 'pwn/runtime/preflight_checker'
    autoload :REPL, 'pwn/runtime/repl'
    autoload :ThreadPool, 'pwn/runtime/thread_pool'
    autoload :JSONPath, 'pwn/runtime/json_path'
    autoload :Stdio, 'pwn/runtime/stdio'

    # Display a List of Every PWN::Runtime Module

    # Author(s):: 0day Inc. <support@0dayinc.com>

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    public_class_method def self.help
      puts "USAGE:
        # Display a List of Every PWN::Runtime Module
        #{self}.authors
      "
      constants.sort
    end
  end
end
