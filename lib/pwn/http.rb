# frozen_string_literal: true

module PWN
  # This file, using the autoload directive loads HTTP modules
  # into memory only when they're needed. For more information, see:
  # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
  module HTTP
    autoload :MitmProxy, 'pwn/http/mitm_proxy'
    autoload :OpenAPI, 'pwn/http/open_api'
    autoload :Spider, 'pwn/http/spider'
    autoload :TransparentBrowser, 'pwn/http/transparent_browser'
    autoload :URIScheme, 'pwn/http/uri_scheme'

    # Display a List of Every PWN::HTTP Module

    # Author(s):: 0day Inc. <support@0dayinc.com>

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    public_class_method def self.help
      puts "USAGE:
        # Display a List of Every PWN::HTTP Module
        #{self}.authors
      "
      constants.sort
    end
  end
end
