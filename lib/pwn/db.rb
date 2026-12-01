# frozen_string_literal: true

module PWN
  # This file, using the autoload directive loads DB modules
  # into memory only when they're needed. For more information, see:
  # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
  module DB
    autoload :DAOLDAP, 'pwn/db/dao_ldap'
    autoload :DAOMongo, 'pwn/db/dao_mongo'
    autoload :DAOPostgres, 'pwn/db/dao_postgres'
    autoload :DAOSQLite3, 'pwn/db/dao_sqlite3'

    # Display a List of Every PWN::DB Module

    # Author(s):: 0day Inc. <support@0dayinc.com>

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    public_class_method def self.help
      puts "USAGE:
        # Display a List of Every PWN::DB Module
        #{self}.authors
      "
      constants.sort
    end
  end
end
