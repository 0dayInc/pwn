# frozen_string_literal: true

require 'json'
require 'pwn/version'
require 'yaml'

# json_schemer 2.5.0 uses the syntax class only when `implements` is public.
# regexp_parser 2.13 keeps that writer private, so json_schemer builds an
# instance and then raises NoMethodError on `implements`. A stripped
# `bin/pwn-ai` process does not have that gem; skip the patch there.
begin
  require 'regexp_parser'
  Regexp::Syntax::Base.singleton_class.class_eval { public :implements } if Regexp::Syntax::Base.respond_to?(:implements, true) && !Regexp::Syntax::Base.respond_to?(:implements)
rescue LoadError
  nil
end

# Thank you for choosing the Continuous Security Integrtion Framework!
# Your Source for Source Code Analysis, Vulnerability Scanning, Exploitation,
# & General Security Testing in a Continuous Integration Environment
module PWN
  $stdout.sync = true # < Ensure that all print statements output progress in realtime
  $stdout.flush       # < Ensure that all print statements output progress in realtime
  autoload :AI, 'pwn/ai'
  # Installs the JSON encoder guards at load; an autoload alone would leave them off until first reference.
  require 'pwn/ai/json_text'
  autoload :Cloud, 'pwn/cloud'
  autoload :Banner, 'pwn/banner'
  autoload :Bounty, 'pwn/bounty'
  autoload :Blockchain, 'pwn/blockchain'
  autoload :Config, 'pwn/config'
  autoload :Engagement, 'pwn/engagement'
  autoload :Redaction, 'pwn/redaction'
  autoload :Setup, 'pwn/setup'
  autoload :FFI, 'pwn/ffi'
  autoload :Auth, 'pwn/auth'
  autoload :CICD, 'pwn/cicd'
  autoload :Comms, 'pwn/comms'
  autoload :DB, 'pwn/db'
  autoload :Doc, 'pwn/doc'
  autoload :Exploit, 'pwn/exploit'
  autoload :Fuzz, 'pwn/fuzz'
  autoload :HTTP, 'pwn/http'
  autoload :Hardware, 'pwn/hardware'
  autoload :Isolate, 'pwn/isolate'
  autoload :Log, 'pwn/log'
  autoload :Net, 'pwn/net'
  autoload :PII, 'pwn/pii'
  autoload :Queue, 'pwn/queue'
  autoload :RE, 'pwn/re'
  autoload :Recon, 'pwn/recon'
  autoload :Runtime, 'pwn/runtime'
  require 'pwn/runtime/fingerprint'
  autoload :SCM, 'pwn/scm'
  autoload :Scan, 'pwn/scan'
  autoload :Triage, 'pwn/triage'
  autoload :Vault, 'pwn/vault'
  autoload :VM, 'pwn/vm'
  autoload :Reports, 'pwn/reports'
  autoload :SAST, 'pwn/sast'
  autoload :SBOM, 'pwn/sbom'
  autoload :WWW, 'pwn/www'

  # Initialize Options for Drivers

  PWN::Config::Mgmt.init_driver_options

  # Display a List of Every PWN Module

  public_class_method def self.help
    constants.sort
  end

rescue StandardError => e
  puts e.backtrace
  raise e
end
