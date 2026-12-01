# frozen_string_literal: true

module PWN
  module Comms
    # This plugin is used for sending email from multiple mail agents such as
    # corporate mail, yahoo, hotmail/live, and mail relays (spoofing).  Supports
    # sending multiple file attachments and works pretty well.
    module MailAgent
      # Supported Method Parameters::
      # parent_mail_agent(
      #   from: 'required',
      #   to: 'required',
      #   cc: 'optional',
      #   bcc: 'optional',
      #   reply_to: 'optional',
      #   subject: 'optional',
      #   html_body: 'optional',
      #   txt_body: 'optional alternative to :html_body',
      #   attachments_hash: {
      #     'attachment_name1.doc': 'attachment file path 1',
      #     'attachment_name2.xls': 'attachment file path 2'
      #   },
      #   address: 'smtp server ip or domain',
      #   port: 'smtp port',
      #   tls_auto: true|false,
      #   username: 'optional',
      #   password: 'optional',
      #   debug: true|false
      # )
      @@logger = PWN::Log::PWNLogger.create
      @@options = {}
      @@override_options = {}
      @@subject_prefix = false
      @@append_inputs = false

      # Default options can be set so that they don't have to be repeated.
      #
      #   Pony.options = { :from => 'noreply@example.com', :via => :smtp, :via_options => { :host => 'smtp.yourserver.com' } }
      #   Pony.mail(:to => 'foo@bar') # Sends mail to foo@bar from noreply@example.com using smtp
      #   Pony.mail(:from => 'pony@example.com', :to => 'foo@bar') # Sends mail to foo@bar from pony@example.com using smtp
      public_class_method def self.options=(value)
        @@options = value
      end

      # Method usage N/A

      public_class_method def self.options
        @@options
      end

      # Method usage N/A

      public_class_method def self.override_options=(value)
        @@override_options = value
      end

      # Method usage N/A

      public_class_method def self.override_options
        @@override_options
      end

      # Method usage N/A

      public_class_method def self.subject_prefix(opts = {})
        @@subject_prefix = opts[:value]
      end

      # Method usage N/A

      public_class_method def self.append_inputs
        @@append_inputs = true
      end

      # Send an email
      #   Pony.mail(:to => 'you@example.com', :from => 'me@example.com', :subject => 'hi', :body => 'Hello there.')
      #   Pony.mail(:to => 'you@example.com', :html_body => '<h1>Hello there!</h1>', :body => "In case you can't read html, Hello there.")
      #   Pony.mail(:to => 'you@example.com', :cc => 'him@example.com', :from => 'me@example.com', :subject => 'hi', :body => 'Howsit!')
      public_class_method def self.mail(opts = {})
        opts[:body] = "#{opts[:body]}/n #{opts}" if @@append_inputs

        opts = @@options.merge opts
        opts = opts.merge @@override_options

        opts[:subject] = "#{@@subject_prefix}#{opts[:subject]}" if @@subject_prefix

        raise ArgumentError, ':to is required' unless opts[:to]

        opts[:via] = default_delivery_method unless opts.key?(:via)

        if opts.key?(:via) && opts[:via] == :sendmail
          opts[:via_options] ||= {}
          opts[:via_options][:location] ||= sendmail_binary
        end

        deliver(mail: build_mail(opts))
      end

      # Method usage N/A

      public_class_method def self.permissable_options
        standard_options + non_standard_options
      end

      # Method usage N/A

      private_class_method def self.deliver(opts = {})
        opts[:mail].deliver!
      end

      # Method usage N/A

      public_class_method def self.default_delivery_method
        File.executable?(sendmail_binary) ? :sendmail : :smtp
      end

      # Method usage N/A

      public_class_method def self.standard_options
        %i[
          to
          cc
          bcc
          from
          subject
          content_type
          message_id
          sender
          reply_to
          smtp_envelope_to
        ]
      end

      # Method usage N/A

      public_class_method def self.non_standard_options
        %i[
          attachments
          body
          charset
          enable_starttls_auto
          headers
          html_body
          text_part_charset
          via
          via_options
          body_part_header
          html_body_part_header
        ]
      end

      # Method usage N/A

      public_class_method def self.build_mail(opts = {})
        mail = Mail.new do |m|
          opts[:date] ||= Time.now
          opts[:from] ||= 'pony@unknown'
          opts[:via_options] ||= {}

          opts.each do |k, v|
            next if non_standard_options.include?(k)

            m.send(k, v)
          end

          # Automatic handling of multipart messages in the underlying
          # mail library works pretty well for the most part, but in
          # the case where we have attachments AND text AND html bodies
          # we need to explicitly define a second multipart/alternative
          # boundary to encapsulate the body-parts within the
          # multipart/mixed boundary that will be created automatically.
          if opts[:attachments] && opts[:html_body] && opts[:body]
            m.part(content_type: 'multipart/alternative') do |p|
              p.html_part = build_html_part(opts)
              p.text_part = build_text_part(opts)
            end

          # Otherwise if there is more than one part we still need to
          # ensure that they are all declared to be separate.
          elsif opts[:html_body] || opts[:attachments]
            m.html_part = build_html_part(opts) if opts[:html_body]

            m.text_part = build_text_part(opts) if opts[:body]

          elsif opts[:body]
            # If all we have is a text body, we don't need to worry about parts.
            m.body opts[:body]
          end

          m.delivery_method opts[:via], opts[:via_options]
        end

        (opts[:headers] ||= {}).each do |key, value|
          mail[key] = value
        end

        add_attachments(mail: mail, attachments: opts[:attachments]) if opts[:attachments]

        mail.charset = opts[:charset] if opts[:charset] # charset must be set after setting content_type

        mail.text_part.charset = opts[:text_part_charset] if mail.multipart? && opts[:text_part_charset]
        set_content_type(mail: mail, user_content_type: opts[:content_type])
        mail
      end

      # Method usage N/A

      public_class_method def self.build_html_part(opts = {})
        Mail::Part.new(content_type: 'text/html;charset=UTF-8') do
          content_transfer_encoding 'quoted-printable'
          body Mail::Encodings::QuotedPrintable.encode(opts[:html_body])
          if opts[:html_body_part_header] && opts[:html_body_part_header].is_a?(Hash)
            opts[:html_body_part_header].each do |k, v|
              header[k] = v
            end
          end
        end
      end

      # Method usage N/A

      public_class_method def self.build_text_part(opts = {})
        Mail::Part.new(content_type: 'text/plain') do
          content_type opts[:charset] if opts[:charset]
          body opts[:body]
          if opts[:body_part_header] && opts[:body_part_header].is_a?(Hash)
            opts[:body_part_header].each do |k, v|
              header[k] = v
            end
          end
        end
      end

      # Method usage N/A

      public_class_method def self.set_content_type(opts = {})
        mail = opts[:mail]
        user_content_type = opts[:user_content_type]
        params = mail.content_type_parameters || {}
        case params
        when user_content_type
          content_type = user_content_type
        when mail.has_attachments?
          if mail.attachments.detect(&:inline?)
            content_type = ['multipart', 'related', params]
          else
            content_type = ['multipart', 'mixed', params]
          end
        when mail.multipart?
          content_type = ['multipart', 'alternative', params]
        else
          content_type = false
        end
        mail.content_type = content_type if content_type
      end

      # Method usage N/A

      public_class_method def self.add_attachments(opts = {})
        mail = opts[:mail]
        attachments = opts[:attachments] ||= {}
        attachments.each do |name, body|
          name = name.gsub(/\s+/, ' ')

          # mime-types wants to send these as "quoted-printable"
          if name.match?('.xlsx')
            mail.attachments[name] = {
              content: Base64.strict_encode64(body),
              transfer_encoding: :base64
            }
          else
            mail.attachments[name] = body
          end
          mail.attachments[name].add_content_id("<#{name}@#{Socket.gethostname}>")
        end
      end

      # Method usage N/A

      public_class_method def self.sendmail_binary
        sendmail = `which sendmail`.chomp
        sendmail.empty? ? '/usr/sbin/sendmail' : sendmail
      end

      private_class_method def self.parent_mail_agent(opts = {})
        from = opts[:from]
        to = opts[:to]
        cc = opts[:cc]
        bcc = opts[:bcc]
        reply_to = opts[:reply_to]
        subject = opts[:subject]
        html_body = opts[:html_body]
        txt_body = opts[:txt_body] # If HTML is NOT supported or desired
        authentication = opts[:authentication]
        attachments_hash = {}
        opts[:attachments_hash]&.each do |attachment_name, attachment_path|
          attachments_hash[attachment_name] = File.binread(attachment_path)
        end

        debug = opts[:debug]

        address = opts[:address]
        port = opts[:port]
        tls_auto = opts[:tls_auto]
        username = opts[:username]
        password = if !username.nil? && opts[:password].nil?
                     PWN::Auth::Prompt.mask_password
                   else
                     opts[:password]
                   end

        @@logger.info("DEBUG ENABLED: from: #{from.inspect}, to: #{to.inspect}, cc: #{cc.inspect}, bcc: #{bcc.inspect}, reply_to: #{reply_to} subject: #{subject.inspect}, html_body: #{html_body.inspect}, txt_body: #{txt_body.inspect}, attachments: #{attachments_hash.inspect}, address: #{address.inspect}, port: #{port.inspect}, username: #{username.inspect}, password: #{password.inspect} enable_starttls_auto: #{tls_auto.inspect}, authentication: #{authentication.inspect}") if debug == true
        # The :body symbol below is known to be problematic until the author of pony fixes it.  better to use :html_body symbol
        mail(
          from: from,
          to: to,
          cc: cc,
          bcc: bcc,
          reply_to: reply_to,
          subject: subject,
          html_body: html_body,
          body: txt_body,
          attachments: attachments_hash,
          via: :smtp,
          via_options: {
            address: address,
            port: port,
            enable_starttls_auto: tls_auto,
            user_name: username,
            password: password,
            authentication: authentication.to_sym,
            domain: 'localhost.localdomain'
          }
        )
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # PWN::Comms::MailAgent.office365(
      #   from: 'required',
      #   to: 'required',
      #   cc: 'optional',
      #   bcc: 'optional',
      #   reply_to: 'optional',
      #   subject: 'optional',
      #   html_body: 'optional',
      #   txt_body: 'optional alternative to :html_body',
      #   attachments_hash: {
      #     'attachment_name1.doc': 'attachment file path 1',
      #     'attachment_name2.xls': 'attachment file path 2'
      #   },
      #   username: 'required username',
      #   password: 'optional (but will be prompted if not submitted)',
      #   debug: true|false
      # )

      public_class_method def self.office365(opts = {})
        # Send mail from corporate mail solution
        opts[:address] = 'smtp.office365.com'
        opts[:port] = 587
        opts[:tls_auto] = true
        opts[:authentication] = :login
        parent_mail_agent(opts)
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # PWN::Comms::MailAgent.gmail(
      #   from: 'required',
      #   to: 'required',
      #   cc: 'optional',
      #   bcc: 'optional',
      #   reply_to: 'optional',
      #   subject: 'optional',
      #   html_body: 'optional',
      #   txt_body: 'optional alternative to :html_body',
      #   attachments_hash: {
      #     'attachment_name1.doc': 'attachment file path 1',
      #     'attachment_name2.xls': 'attachment file path 2'
      #   },
      #   username: 'required',
      #   password: 'optional (but will be prompted if not submitted)'
      #   debug: true|false
      # )

      public_class_method def self.gmail(opts = {})
        opts[:address] = 'smtp.gmail.com'
        opts[:port] = 587
        opts[:tls_auto] = true
        opts[:authentication] = :plain
        parent_mail_agent(opts)
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # PWN::Comms::MailAgent.hotmail_n_live(
      #   from: 'required',
      #   to: 'required',
      #   cc: 'optional',
      #   bcc: 'optional',
      #   reply_to: 'optional',
      #   subject: 'optional',
      #   html_body: 'optional',
      #   txt_body: 'optional alternative to :html_body',
      #   attachments_hash: {
      #     'attachment_name1.doc': 'attachment file path 1',
      #     'attachment_name2.xls': 'attachment file path 2'
      #   },
      #   username: 'required',
      #   password: 'optional (but will be prompted if not submitted)'
      #   debug: true|false
      # )

      public_class_method def self.hotmail_n_live(opts = {})
        opts[:address] = 'smtp.live.com'
        opts[:port] = 587
        opts[:tls_auto] = true
        opts[:authentication] = :plain
        parent_mail_agent(opts)
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # PWN::Comms::MailAgent.yahoo(
      #   from: 'required',
      #   to: 'required',
      #   cc: 'optional',
      #   bcc: 'optional',
      #   reply_to: 'optional',
      #   subject: 'optional',
      #   html_body: 'optional',
      #   txt_body: 'optional alternative to :html_body',
      #   attachments_hash: {
      #     'attachment_name1.doc': 'attachment file path 1',
      #     'attachment_name2.xls': 'attachment file path 2'
      #   },
      #   username: 'required',
      #   password: 'optional (but will be prompted if not submitted)'
      #   debug: true|false
      # )

      public_class_method def self.yahoo(opts = {})
        opts[:address] = 'smtp.mail.yahoo.com'
        opts[:port] = 587
        opts[:tls_auto] = true
        opts[:authentication] = :plain
        parent_mail_agent(opts)
      rescue StandardError => e
        raise e
      end

      # Supported Method Parameters::
      # PWN::Comms::MailAgent.manual(
      #   from: 'required',
      #   to: 'required',
      #   cc: 'optional',
      #   bcc: 'optional',
      #   reply_to: 'optional',
      #   subject: 'optional',
      #   html_body: 'optional',
      #   txt_body: 'optional alternative to :html_body',
      #   attachments_hash: {
      #     'attachment_name1.doc': 'attachment file path 1',
      #     'attachment_name2.xls': 'attachment file path 2'
      #   },
      #   address: 'smtp server ip or domain',
      #   port: 'smtp port',
      #   tls_auto: true|false,
      #   username: 'optional',
      #   password: 'optional',
      #   debug: true|false
      # )

      public_class_method def self.manual(opts = {})
        # Spoof mail from known relay
        opts[:authentication] = :plain if opts[:authentication].nil?
        parent_mail_agent(opts)
      rescue StandardError => e
        raise e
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
          # attachment_name1.doc: attachment file path 1,
          #{self}.office365(
            from: 'required - sender account or address to bind as operator',
            to: 'required - to value consumed by #office365',
            cc: 'optional - cc value consumed by #office365',
            bcc: 'optional - bcc value consumed by #office365',
            reply_to: 'optional - reply to value consumed by #office365',
            subject: 'optional - subject value consumed by #office365',
            html_body: 'optional - html body value consumed by #office365',
            txt_body: 'optional - optional alternative to :html_body',
            attachments_hash: 'optional - attachments hash value consumed by #office365',
            username: 'required - required username',
            password: 'optional - optional (but will be prompted if not submitted)',
            debug: 'optional - debug value consumed by #office365',
            address: 'optional - address value consumed by #office365',
            port: 'optional - TCP/UDP port number',
            tls_auto: 'optional - tls auto value consumed by #office365',
            authentication: 'optional - authentication value consumed by #office365'
          )

          # attachment_name1.doc: attachment file path 1,
          #{self}.gmail(
            from: 'required - sender account or address to bind as operator',
            to: 'required - to value consumed by #gmail',
            cc: 'optional - cc value consumed by #gmail',
            bcc: 'optional - bcc value consumed by #gmail',
            reply_to: 'optional - reply to value consumed by #gmail',
            subject: 'optional - subject value consumed by #gmail',
            html_body: 'optional - html body value consumed by #gmail',
            txt_body: 'optional - optional alternative to :html_body',
            attachments_hash: 'optional - attachments hash value consumed by #gmail',
            username: 'required - username value consumed by #gmail',
            password: 'optional - optional (but will be prompted if not submitted)',
            debug: 'optional - debug value consumed by #gmail',
            address: 'optional - address value consumed by #gmail',
            port: 'optional - TCP/UDP port number',
            tls_auto: 'optional - tls auto value consumed by #gmail',
            authentication: 'optional - authentication value consumed by #gmail'
          )

          # attachment_name1.doc: attachment file path 1,
          #{self}.hotmail_n_live(
            from: 'required - sender account or address to bind as operator',
            to: 'required - to value consumed by #hotmail_n_live',
            cc: 'optional - cc value consumed by #hotmail_n_live',
            bcc: 'optional - bcc value consumed by #hotmail_n_live',
            reply_to: 'optional - reply to value consumed by #hotmail_n_live',
            subject: 'optional - subject value consumed by #hotmail_n_live',
            html_body: 'optional - html body value consumed by #hotmail_n_live',
            txt_body: 'optional - optional alternative to :html_body',
            attachments_hash: 'optional - attachments hash value consumed by #hotmail_n_live',
            username: 'required - username value consumed by #hotmail_n_live',
            password: 'optional - optional (but will be prompted if not submitted)',
            debug: 'optional - debug value consumed by #hotmail_n_live',
            address: 'optional - address value consumed by #hotmail_n_live',
            port: 'optional - TCP/UDP port number',
            tls_auto: 'optional - tls auto value consumed by #hotmail_n_live',
            authentication: 'optional - authentication value consumed by #hotmail_n_live'
          )

          # attachment_name1.doc: attachment file path 1,
          #{self}.yahoo(
            from: 'required - sender account or address to bind as operator',
            to: 'required - to value consumed by #yahoo',
            cc: 'optional - cc value consumed by #yahoo',
            bcc: 'optional - bcc value consumed by #yahoo',
            reply_to: 'optional - reply to value consumed by #yahoo',
            subject: 'optional - subject value consumed by #yahoo',
            html_body: 'optional - html body value consumed by #yahoo',
            txt_body: 'optional - optional alternative to :html_body',
            attachments_hash: 'optional - attachments hash value consumed by #yahoo',
            username: 'required - username value consumed by #yahoo',
            password: 'optional - optional (but will be prompted if not submitted)',
            debug: 'optional - debug value consumed by #yahoo',
            address: 'optional - address value consumed by #yahoo',
            port: 'optional - TCP/UDP port number',
            tls_auto: 'optional - tls auto value consumed by #yahoo',
            authentication: 'optional - authentication value consumed by #yahoo'
          )

          # attachment_name1.doc: attachment file path 1,
          #{self}.manual(
            from: 'required - sender account or address to bind as operator',
            to: 'required - to value consumed by #manual',
            cc: 'optional - cc value consumed by #manual',
            bcc: 'optional - bcc value consumed by #manual',
            reply_to: 'optional - reply to value consumed by #manual',
            subject: 'optional - subject value consumed by #manual',
            html_body: 'optional - html body value consumed by #manual',
            txt_body: 'optional - optional alternative to :html_body',
            attachments_hash: 'optional - attachments hash value consumed by #manual',
            address: 'optional - smtp server ip or domain',
            port: 'optional - smtp port',
            tls_auto: 'optional - tls auto value consumed by #manual',
            username: 'optional - username value consumed by #manual',
            password: 'optional - password value consumed by #manual',
            debug: 'optional - debug value consumed by #manual',
            authentication: 'optional - authentication value consumed by #manual'
          )

          # Default options can be set so that they dont have to be repeated
          #{self}.options

          # Method usage N/A
          #{self}.options

          # Method usage N/A
          #{self}.override_options

          # Method usage N/A
          #{self}.override_options

          # Method usage N/A
          #{self}.subject_prefix(
            value: 'optional - integer or string to pack/encode'
          )

          # Method usage N/A
          #{self}.append_inputs

          # Send an email
          #{self}.mail(
            body: 'optional - body value consumed by #mail',
            subject: 'optional - subject value consumed by #mail',
            to: 'required - to value consumed by #mail',
            via: 'optional - via value consumed by #mail',
            via_options: 'optional - via options value consumed by #mail'
          )

          # Method usage N/A
          #{self}.permissable_options

          # Method usage N/A
          #{self}.default_delivery_method

          # Method usage N/A
          #{self}.standard_options

          # Method usage N/A
          #{self}.non_standard_options

          # Method usage N/A
          #{self}.build_mail(
            date: 'optional - date value consumed by #build_mail',
            from: 'optional - sender account or address to bind as operator',
            via_options: 'optional - via options value consumed by #build_mail',
            attachments: 'optional - attachments value consumed by #build_mail',
            html_body: 'optional - html body value consumed by #build_mail (defaults to opts[:attachments])',
            body: 'optional - body value consumed by #build_mail',
            via: 'optional - via value consumed by #build_mail',
            headers: 'optional - headers value consumed by #build_mail',
            charset: 'optional - charset value consumed by #build_mail',
            text_part_charset: 'optional - text part charset value consumed by #build_mail',
            content_type: 'optional - content type value consumed by #build_mail'
          )

          # Method usage N/A
          #{self}.build_html_part(
            html_body: 'optional - html body value consumed by #build_html_part',
            html_body_part_header: 'optional - html body part header value consumed by #build_html_part'
          )

          # Method usage N/A
          #{self}.build_text_part(
            charset: 'optional - charset value consumed by #build_text_part',
            body: 'optional - body value consumed by #build_text_part',
            body_part_header: 'optional - body part header value consumed by #build_text_part'
          )

          # Method usage N/A
          #{self}.set_content_type(
            mail: 'optional - mail value consumed by #set_content_type',
            user_content_type: 'optional - user content type value consumed by #set_content_type'
          )

          # Method usage N/A
          #{self}.add_attachments(
            mail: 'optional - mail value consumed by #add_attachments',
            attachments: 'optional - attachments value consumed by #add_attachments'
          )

          # Method usage N/A
          #{self}.sendmail_binary

          # Print the AUTHOR(S) string for this module.
          #{self}.authors
        "
        constants.sort
      end
    end
  end
end
