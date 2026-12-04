# frozen_string_literal: true

require 'json'
require 'fileutils'
require 'ipaddr'
require 'time'
require 'uri'

module PWN
  # Engagement scope, host state, and vault refs under ~/.pwn/engagements.
  module Engagement
    autoload :Memory, 'pwn/engagement/memory'

    ROOT = File.join(Dir.home, '.pwn', 'engagements')
    ACTIVE_FILE = File.join(ROOT, 'active')

    # A dotted name in free text is a host only when it is not a path segment
    # (preceded by /), not a method call or index (followed by ( [ { }), not
    # a file (known extension, or an underscore, which DNS labels cannot
    # carry), not a one-letter receiver (d.dig, m.upcase) and not an artifact
    # handle; an IPv4 followed by /n is kept whole as a CIDR so in_scope?
    # checks the range, not its network address.
    FREE_TEXT_TARGET_RX = %r{(?<![\w./:-])((?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?|[A-Za-z0-9][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})(?![\w(\[{}-])}
    # user@host names a host only behind a remote-login client; everywhere
    # else (login payloads, wordlists) alice@example.com is an e-mail address.
    LOGIN_CUE_RX = /\b(?:ssh|scp|sftp|rsync|ftp|telnet|smbclient|rpcclient|psql|mysql|redis-cli|mongosh?)\b[^|;&\n]*@\z/i
    # Code is full of dotted identifiers (ops.each, sys.stdin, json.tool), so a
    # dotted name in free text is a host only when its last label is a known
    # TLD / special-use name, or when a network cue precedes it (user@, a
    # network client such as nmap/curl/ssh, Host:, --host/-h/--target/-u).
    HOST_TLDS = %w[
      com net org io dev app ai co me tv cc info biz xyz cloud online site tech store shop bank security page link
      us uk de fr jp cn ru br au ca in it nl es se ch no fi dk pl be at cz ie nz za kr mx ar pt tr ua il sg hk tw eu asia
      gov edu mil int arpa example test local localhost lan home corp internal intranet invalid onion htb thm lab box
    ].to_set.freeze
    NETWORK_CUE_RX = /(?:@|\b(?:nmap|masscan|curl|wget|nc|ncat|netcat|ping6?|traceroute|ssh|scp|sftp|telnet|ftp|dig|host|nslookup|whois|nikto|nuclei|ffuf|gobuster|dirb|wfuzz|sqlmap|hydra|medusa|smbclient|rpcclient|enum4linux|snmpwalk|s_client|httpx|whatweb|wpscan|testssl(?:\.sh)?|amass|subfinder|openvpn|scan|probe)\b[^|;&\n]*?|Host:\s*|(?:--host|--target|--url|-h|-t|-u)[\s=])\z/i
    FILE_EXTENSIONS = %w[
      json bin html htm txt js mjs cjs ts tsx jsx css scss log pdf md markdown rb py pyc sh bash zsh yaml yml xml csv tsv
      png jpg jpeg gif svg ico webp bmp zip tar gz tgz bz2 xz 7z rar pem key crt cer der p12 pfx jks jar war ear class
      php asp aspx jsp sql db sqlite sqlite3 conf cfg ini env toml lock bak old tmp out err lst dat map wasm so dll exe
      elf img iso dmp core pcap pcapng har gem gemspec docx xlsx pptx doc xls ppt rtf odt mp3 mp4 wav avi mov woff woff2 ttf
      eot otf swf dex apk ipa deb rpm msi cab patch diff orig swp pid sock txt~ bin~
    ].to_set.freeze

    public_class_method def self.open(opts = {})
      name = validate_name(name: opts[:name] || opts[:engagement] || 'default')
      FileUtils.mkdir_p(ROOT)
      path = File.join(ROOT, "#{name}.json")
      row = File.file?(path) ? JSON.parse(File.read(path), symbolize_names: true) : {}
      row[:name] = name
      row[:scope_cidrs] = Array(opts[:scope_cidrs] || row[:scope_cidrs])
      row[:scope_domains] = Array(opts[:scope_domains] || row[:scope_domains])
      row[:excluded] = Array(opts[:excluded] || row[:excluded])
      row[:roe] = (opts[:roe] || row[:roe]).to_s
      row[:window] = opts[:window] || row[:window]
      row[:findings] ||= []
      File.write(path, JSON.pretty_generate(row))
      File.write(ACTIVE_FILE, name)
      row = row.merge(path: path, active: true)
      dir = File.join(ROOT, row[:name].to_s)
      FileUtils.mkdir_p(File.join(dir, 'evidence'))
      hosts_path = File.join(dir, 'hosts.json')
      File.write(hosts_path, JSON.generate({})) unless File.file?(hosts_path)
      row.merge(dir: dir, hosts: hosts_path)
    end

    public_class_method def self.close(opts = {})
      FileUtils.rm_f(ACTIVE_FILE) if opts.is_a?(Hash)
      { active: nil }
    end

    public_class_method def self.status(opts = {})
      name = opts[:name] || opts[:engagement] || current_name
      base = if name.nil?
               { active: nil }
             else
               name = validate_name(name: name)
               path = File.join(ROOT, "#{name}.json")
               if File.file?(path)
                 JSON.parse(File.read(path), symbolize_names: true).merge(active: name)
               else
                 { active: name, missing: true }
               end
             end
      base.merge(hosts: hosts(opts))
    end

    public_class_method def self.in_scope?(opts = {})
      token = (opts[:host] || opts[:ip] || opts[:target] || opts[:url]).to_s
      return true if token.empty?

      roe = load_roe
      host = scope_host(target: token)
      if roe[:present]
        deny = Array(roe[:targets_deny])
        return false if deny.any? { |ex| scope_match?(host: host, target: ex, deny: true) }

        allow = Array(roe[:targets_allow])
        return false unless allow.empty? || allow.any? { |target| scope_match?(host: host, target: target) }
      end

      row = status(name: opts[:name] || opts[:engagement])
      return true if row[:active].nil?
      return false if row[:missing]

      enforce = engagement_enforce
      return true if enforce == 'off'

      return false if Array(row[:excluded]).any? { |ex| scope_match?(host: host, target: ex, deny: true) }

      cidrs = Array(row[:scope_cidrs]).map(&:to_s).reject(&:empty?)
      domains = Array(row[:scope_domains]).map(&:to_s).reject(&:empty?)
      return true if cidrs.empty? && domains.empty?

      ip_ok = begin
        addr = IPAddr.new(host)
        cidrs.any? { |c| IPAddr.new(c).include?(addr) }
      rescue StandardError
        false
      end
      dom_ok = domains.any? { |d| host == d || host.end_with?(".#{d}") }
      ip_ok || dom_ok
    end

    public_class_method def self.warn_unless_in_scope(opts = {})
      return { ok: true } if in_scope?(opts) || opts[:override] == true

      { ok: false, warning: "out of scope: #{opts[:host] || opts[:ip] || opts[:target]}", override_required: true }
    end

    public_class_method def self.record_host(opts = {})
      name = scope_name(name: opts[:name], engagement: opts[:engagement])
      check = warn_unless_in_scope(opts.merge(name: name, engagement: name))
      return check.merge(recorded: false) unless check[:ok]

      dir = File.join(ROOT, name || 'default')
      FileUtils.mkdir_p(dir)
      path = File.join(dir, 'hosts.json')
      store = File.file?(path) ? JSON.parse(File.read(path), symbolize_names: true) : {}
      host = (opts[:host] || opts[:ip]).to_s
      row = store[host.to_sym] || { host: host, ports: [], services: [], notes: [], creds: [] }
      incoming = Array(opts[:ports]).map do |port|
        port.is_a?(Hash) ? port.transform_keys(&:to_sym) : { port: port }
      end
      by_port = {}
      (Array(row[:ports]) + incoming).each do |item|
        item = item.is_a?(Hash) ? item.transform_keys(&:to_sym) : { port: item }
        key = item[:port]
        by_port[key] = (by_port[key] || {}).merge(item)
      end
      row[:ports] = by_port.values.map { |item| item.keys == [:port] ? item[:port] : item }
      row[:services] = (Array(row[:services]) + Array(opts[:services])).uniq
      row[:notes] = (Array(row[:notes]) + Array(opts[:notes])).uniq
      row[:creds] = (Array(row[:creds]) + Array(opts[:creds])).uniq
      store[host.to_sym] = row
      File.write(path, JSON.pretty_generate(store))
      row
    end

    public_class_method def self.hosts(opts = {})
      name = storage_name(name: opts[:name], engagement: opts[:engagement])
      path = File.join(ROOT, name, 'hosts.json')
      return {} unless File.file?(path)

      JSON.parse(File.read(path), symbolize_names: true)
    end

    public_class_method def self.merge_scan(opts = {})
      name = scope_name(name: opts[:name], engagement: opts[:engagement])
      Array(opts[:hosts] || opts[:results]).each do |row|
        row = row.transform_keys(&:to_sym) if row.respond_to?(:transform_keys)
        record_host(
          host: row[:host] || row['host'],
          ports: [{ port: row[:port] || row['port'], proto: row[:proto], service: row[:service], version: row[:version], scripts: row[:scripts] }.compact],
          services: [row[:service] || row['service']].compact,
          override: opts[:override],
          engagement: name
        )
      end
      hosts(name: name)
    end

    public_class_method def self.record_scan(opts = {})
      name = storage_name(name: opts[:name], engagement: opts[:engagement])
      dir = File.join(ROOT, name, 'scans')
      FileUtils.mkdir_p(dir)
      at = opts[:at] || Time.now.utc
      at = Time.parse(at.to_s).utc unless at.is_a?(Time)
      path = File.join(dir, "nmap-#{at.utc.strftime('%Y%m%dT%H%M%SZ')}.json")
      body = {
        at: at.utc.iso8601,
        kind: opts[:kind] || 'nmap',
        xml: opts[:xml],
        hosts: opts[:hosts],
        ports: opts[:ports]
      }
      File.write(path, JSON.pretty_generate(body))
      body.merge(path: path)
    end

    public_class_method def self.scans(opts = {})
      name = storage_name(name: opts[:name], engagement: opts[:engagement])
      dir = File.join(ROOT, name, 'scans')
      Dir.glob('nmap-*.json', base: dir).map do |basename|
        path = File.join(dir, basename)
        JSON.parse(File.read(path), symbolize_names: true).merge(path: path)
      end
    end

    private_class_method def self.storage_name(opts = {})
      scope_name(name: opts[:name], engagement: opts[:engagement]) || 'default'
    end

    # No active scope is permissive; the default storage directory is not a scope.
    private_class_method def self.scope_name(opts = {})
      raise ArgumentError, 'Conflicting engagement name and engagement aliases' if opts[:name] && opts[:engagement] && opts[:name].to_s != opts[:engagement].to_s

      name = opts[:engagement] || opts[:name] || current_name
      validate_name(name: name) unless name.nil?
    end

    public_class_method def self.current_name(opts = {})
      return nil unless opts.is_a?(Hash)
      return nil unless File.file?(ACTIVE_FILE)

      validate_name(name: File.read(ACTIVE_FILE))
    end

    public_class_method def self.validate_name(opts = {})
      name = opts[:name].to_s
      raise ArgumentError, 'Invalid engagement name: expected a single nonempty filename component' if name.empty? || %w[. ..].include?(name) || name.match?(%r{[/\\\x00-\x1f\x7f]})
      raise ArgumentError, 'Invalid engagement name: active pointer and .json metadata names are reserved' if name == File.basename(ACTIVE_FILE) || name.downcase.end_with?('.json')

      name
    end

    public_class_method def self.deny_if_out_of_scope(opts = {})
      args = opts[:args] || opts[:command] || opts[:text]
      blob = args.is_a?(Hash) ? args.inspect : args.to_s
      roe = load_roe
      tech_hit = Array(roe[:techniques_deny]).find { |t| blob.downcase.include?(t.to_s.downcase) }
      if tech_hit
        return {
          success: false,
          error: "roe_deny: technique #{tech_hit}",
          code: 'ROE_DENY',
          violating: [tech_hit]
        }
      end
      tokens = scope_targets(value: args)
      bad = tokens.reject { |tok| in_scope?(host: tok) }
      return nil if bad.empty?

      {
        success: false,
        error: "out_of_scope: #{bad.first}",
        code: 'SCOPE_DENY',
        violating: bad
      }
    end

    public_class_method def self.load_roe(opts = {})
      path = (opts[:path] || File.join(Dir.home, '.pwn', 'roe.yaml')).to_s
      return { present: false, targets_allow: [], targets_deny: [], techniques_deny: [] } unless File.file?(path)

      require 'yaml'
      raw = YAML.safe_load_file(path, permitted_classes: [], symbolize_names: true)
      raw = {} if raw.nil?
      raise ArgumentError, 'Invalid RoE policy: expected a YAML mapping' unless raw.is_a?(Hash)

      {
        present: true,
        targets_allow: Array(raw[:targets_allow] || raw['targets_allow']),
        targets_deny: Array(raw[:targets_deny] || raw['targets_deny']),
        techniques_deny: Array(raw[:techniques_deny] || raw['techniques_deny']),
        time_windows: raw[:time_windows] || raw['time_windows']
      }
    rescue Psych::Exception, SystemCallError, IOError
      raise ArgumentError, 'Invalid RoE policy: cannot read or parse the policy file'
    end
    private_class_method def self.scope_match?(opts = {})
      target = opts[:target].to_s
      host = opts[:host].to_s
      begin
        network = IPAddr.new(target)
      rescue IPAddr::InvalidAddressError
        raise ArgumentError, 'Invalid scope network' if target.include?('/')

        return host == target || host.end_with?(".#{target}") || (opts[:deny] == true && host.include?(target))
      end
      begin
        network.include?(IPAddr.new(host))
      rescue IPAddr::InvalidAddressError
        false
      end
    end

    # Read typed target fields first; scan code/commands without treating URL
    # paths as extra destinations. IPAddr validates candidates, never resolves DNS.
    private_class_method def self.scope_targets(opts = {})
      value = opts[:value]
      case value
      when Hash
        value.flat_map { |key, item| scope_targets(value: item, typed: key.to_s.match?(/\A(?:hosts?|ips?|targets?|urls?|hostname|address)\z/)) }.uniq
      when Array
        value.flat_map { |item| scope_targets(value: item, typed: opts[:typed]) }.uniq
      when String
        return [scope_host(target: value)] if opts[:typed] && !value.match?(/\s/)

        tokens = []
        rest = value.gsub(%r{[a-z][a-z0-9+.-]*://[^\s"'<>]+}i) do |url|
          tokens << scope_host(target: url)
          ' '
        end
        rest = rest.gsub(/(?<![\w:])[\da-f]*:[\da-f:.]+(?:%[\w.-]+)?/i) do |candidate|
          next candidate unless candidate.match?(/[\da-f]/i)

          address = IPAddr.new(candidate)
          tokens << candidate if address.ipv6?
          ' '
        rescue IPAddr::InvalidAddressError
          candidate
        end
        rest.scan(FREE_TEXT_TARGET_RX) do
          tok = Regexp.last_match(1)
          before = Regexp.last_match.pre_match
          next if file_like?(token: tok)
          next if before.end_with?('@') && !before.match?(LOGIN_CUE_RX)
          next unless ipv4_token?(token: tok) || HOST_TLDS.include?(tok.split('.').last.to_s.downcase) || before.match?(NETWORK_CUE_RX)

          tokens << tok
        end
        tokens.reject(&:empty?).uniq
      else
        []
      end
    end

    # A shell variable in the authority (http://127.0.0.1:$p/) is not a
    # parseable URI; the host is still the part before the port.
    private_class_method def self.url_host(opts = {})
      URI.parse(opts[:url].to_s).hostname.to_s
    rescue URI::InvalidURIError
      opts[:url].to_s[%r{\A[a-z][a-z0-9+.-]*://(?:[^@/\s]*@)?\[?([^\]/:?#\s]+)}i, 1].to_s
    end

    private_class_method def self.ipv4_token?(opts = {})
      opts[:token].to_s.match?(%r{\A(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\z})
    end

    private_class_method def self.file_like?(opts = {})
      token = opts[:token].to_s
      return false if ipv4_token?(token: token)
      return true if token.include?('_')

      labels = token.split('.')
      return true if labels.first.to_s.length == 1

      FILE_EXTENSIONS.include?(labels.last.to_s.downcase)
    end

    private_class_method def self.scope_host(opts = {})
      token = opts[:target].to_s
      return url_host(url: token) if token.include?('://')
      return token if token.match?(%r{\A(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\z})

      host = token.split('/').first.to_s
      return host[/\A\[([^\]]+)\]/, 1] if host.start_with?('[')

      host.count(':') <= 1 ? host.split(':').first.to_s : host
    rescue URI::InvalidURIError
      token
    end

    private_class_method def self.engagement_enforce
      v = (PWN::Config::Env.dig(:engagement, :enforce) if defined?(PWN::Config::Env))
      (v || 'block').to_s
    rescue StandardError
      'block'
    end

    public_class_method def self.authors
      "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
    end

    public_class_method def self.help
      puts "USAGE:
        # Open an engagement and ensure its host/evidence directories exist.
        #{self}.open(
          name: 'optional - engagement identifier (defaults to default)',
          engagement: 'optional - alias for name',
          scope_cidrs: 'optional - Array of CIDR strings',
          scope_domains: 'optional - Array of DNS suffixes',
          excluded: 'optional - Array of excluded hosts',
          roe: 'optional - rules of engagement notes',
          window: 'optional - time window string'
        )

        # Clear the active engagement pointer.
        #{self}.close(
          unused: 'optional - accepted so callers can pass a Hash'
        )

        # Return scope plus persisted host state.
        #{self}.status(
          name: 'optional - engagement identifier',
          engagement: 'optional - alias for name'
        )

        # True when a host or URL is inside the active scope.
        #{self}.in_scope?(
          host: 'optional - hostname or IP',
          ip: 'optional - alias for host',
          target: 'optional - alias for host',
          url: 'optional - URL whose host is checked',
          name: 'optional - explicit engagement name; otherwise use the active engagement',
          engagement: 'optional - alias for name'
        )

        # Warn on out-of-scope targets unless override is true.
        #{self}.warn_unless_in_scope(
          host: 'optional - hostname or IP',
          ip: 'optional - alias for host',
          target: 'optional - alias for host',
          override: 'optional - true continues despite a scope miss'
        )

        # Deep-merge ports, services, notes, and vault refs for a host.
        #{self}.record_host(
          host: 'required - hostname or IP',
          engagement: 'optional - destination engagement name; defaults to the active engagement',
          name: 'optional - alias for engagement',
          ip: 'optional - alias for host',
          ports: 'optional - Array of open ports',
          services: 'optional - Array of service labels',
          notes: 'optional - Array of freeform notes',
          creds: 'optional - Array of vault references',
          override: 'optional - true records an out-of-scope host'
        )

        # Return the host map for an engagement.
        #{self}.hosts(
          name: 'optional - engagement identifier',
          engagement: 'optional - alias for name'
        )

        # Merge structured scan rows into host state.
        #{self}.merge_scan(
          hosts: 'optional - Array of {host, port, service} hashes',
          results: 'optional - alias for hosts',
          override: 'optional - true records out-of-scope hosts',
          engagement: 'optional - engagement identifier (defaults to active)'
        )

        # Persist a timestamped nmap inventory snapshot under the engagement scans/ dir.
        #{self}.record_scan(
          hosts: 'required - inventory host array from NmapIt',
          ports: 'optional - flattened port rows',
          xml: 'optional - source nmap XML path',
          at: 'optional - Time or ISO8601 timestamp of the scan',
          kind: 'optional - scanner kind (defaults to nmap)',
          engagement: 'optional - engagement identifier',
          name: 'optional - alias for engagement'
        )

        # List persisted nmap snapshots oldest-first.
        #{self}.scans(
          name: 'optional - engagement identifier',
          engagement: 'optional - alias for name'
        )

# Return the active engagement name or nil.
#{self}.current_name(
  unused: 'optional - reserved'
)

# Validate an engagement filename component without normalizing it.
#{self}.validate_name(
  name: 'required - nonempty engagement name without separators or control characters; active and .json suffixes are reserved'
)

# Structured denial when args mention an out-of-scope host or denied technique.
#{self}.deny_if_out_of_scope(
  args: 'optional - Hash of tool args',
  command: 'optional - command string',
  text: 'optional - free-form blob to scan'
)

# Load the RoE policy file when present for allow and deny lists.
#{self}.load_roe(
  path: 'optional - filesystem path of roe.yaml (defaults to ~/.pwn/roe.yaml)'
)

        # Print the AUTHOR(S) string for this module.
        #{self}.authors
      "
    end
  end
end
