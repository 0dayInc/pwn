# frozen_string_literal: true

module PWN
  # This file, using the autoload directive loads WWW modules
  # into memory only when they're needed. For more information, see:
  # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
  module WWW
    autoload :CoinbasePro, 'pwn/www/coinbase_pro.rb'
    autoload :Facebook, 'pwn/www/facebook'
    autoload :Linkedin, 'pwn/www/linkedin'
    autoload :Pastebin, 'pwn/www/pastebin'
    autoload :Pandora, 'pwn/www/pandora'
    autoload :Paypal, 'pwn/www/paypal'
    autoload :TradingView, 'pwn/www/trading_view'
    autoload :Twitter, 'pwn/www/twitter'
    autoload :Uber, 'pwn/www/uber'
    autoload :Upwork, 'pwn/www/upwork'
    autoload :Youtube, 'pwn/www/youtube'

    # Display a List of Every PWN::WWW Module

    # Author(s):: 0day Inc. <support@0dayinc.com>

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    public_class_method def self.help
      puts "USAGE:
        # Display a List of Every PWN::WWW Module
        #{self}.authors
      "
      constants.sort
    end
  end
end
