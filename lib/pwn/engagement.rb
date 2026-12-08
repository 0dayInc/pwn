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
    # `host`, `scan` and `probe` are ordinary words in the code the model
    # writes (host = urllib.parse...); a bare TLD word after them is not a
    # destination. The Host: header and the typed flags still are.
    NETWORK_CUE_RX = /(?:@|\b(?:nmap|masscan|curl|wget|nc|ncat|netcat|ping6?|traceroute|ssh|scp|sftp|telnet|ftp|dig|nslookup|whois|nikto|nuclei|ffuf|gobuster|dirb|wfuzz|sqlmap|hydra|medusa|smbclient|rpcclient|enum4linux|snmpwalk|s_client|httpx|whatweb|wpscan|testssl(?:\.sh)?|amass|subfinder|openvpn)\b[^|;&\n]*?|Host:\s*|(?:--host|--target|--url|-h|-t|-u)[\s=])\z/i
    # A token sitting inside a URL path or query (after ?, =, & or a %XX
    # escape such as user%40example.com) is payload, not a destination.
    URL_TAIL_RX = /[?=&%]/
    # Receivers in the model's own code (self.link, this.host) are not hosts.
    CODE_RECEIVERS = %w[self cls this window document console module exports process args opts item row].to_set.freeze
    # NAME=value assignments inside one command; $NAME later names the same
    # host the assignment did, so expand before looking for destinations.
    SHELL_ASSIGN_RX = /(?:\A|[\s;&|(])([A-Za-z_]\w*)=("[^"]*"|'[^']*'|[^\s;&|)]+)/
    FILE_EXTENSIONS = %w[
      json bin html htm txt js mjs cjs ts tsx jsx css scss log pdf md markdown rb py pyc sh bash zsh yaml yml xml csv tsv
      png jpg jpeg gif svg ico webp bmp zip tar gz tgz bz2 xz 7z rar pem key crt cer der p12 pfx jks jar war ear class
      php asp aspx jsp sql db sqlite sqlite3 conf cfg ini env toml lock bak old tmp out err lst dat map wasm so dll exe
      elf img iso dmp core pcap pcapng har gem gemspec docx xlsx pptx doc xls ppt rtf odt mp3 mp4 wav avi mov woff woff2 ttf
      eot otf swf dex apk ipa deb rpm msi cab patch diff orig swp pid sock txt~ bin~ jsonl ndjson pyi pyo gz2
      cookie cookies session hdr headers body resp req cache
    ].to_set.freeze
    # Arguments of HTTP client flags that carry data, not destinations: a
    # header value (-H 'Origin: https://attacker.example'), a request body
    # (-d '{"email":"a.b@lab.test"}'), a cookie jar (-c admin.cookie), an
    # output file. The destination is the URL argument; these are payload.
    # Only behind curl/wget in the same pipeline segment (HTTP_CLIENT_RX):
    # python -c, ruby -e, bash -c and nc -e take programs, not payloads.
    PAYLOAD_FLAG_RX = /(?<=\s|\A)(?:-H|--header|-d|--data(?:-raw|-binary|-urlencode|-ascii)?|--json|-F|--form(?:-string)?|-e|--referer|-A|--user-agent|-b|--cookie|-c|--cookie-jar|-o|--output|-K|--config|-T|--upload-file|-E|--cert|--cacert|--key|-w|--write-out|--post-data|--post-file|--body-data|--body-file|--load-cookies|--save-cookies|--output-document)(?:\s+|=)(?:"(?:[^"\\]|\\.)*"|'[^']*'|\S+)/
    HTTP_CLIENT_RX = /\b(?:curl|wget)\b[^|;&\n]*\z/
    # The same header names written as code or raw HTTP: their value is what
    # the request carries to the target, never where the request goes.
    HEADER_VALUE_RX = /\b(Origin|Referer|Referrer|X-Forwarded-Host|X-Forwarded-For|X-Forwarded-Server|X-Original-URL|X-Rewrite-URL|X-Host|Forwarded)\b(["']?\s*[:=]>?\s*["']?)[^"'\s,;}]+/i
    # alice@lab.test in a login body or a wordlist is an address, not a host;
    # only a remote-login client (LOGIN_CUE_RX) makes user@host a destination.
    EMAIL_RX = /(?<![\w.+-])([\w.+-]+)@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?![\w.-])/
    # Public vulnerability-intelligence and reference services: EPSS, NVD,
    # CVE, OSV, Exploit-DB and its mirror, ATT&CK/CWE/CAPEC, OWASP, CISA KEV.
    # A request that asks for EPSS or CVSS context needs them; reading a
    # public reference is never an action against the engagement's targets.
    INTEL_SOURCES = %w[
      api.first.org epss.cyentia.com services.nvd.nist.gov nvd.nist.gov cve.mitre.org cveawg.mitre.org www.cve.org cve.org
      api.osv.dev osv.dev www.exploit-db.com exploit-db.com gitlab.com api.github.com github.com raw.githubusercontent.com
      www.cisa.gov cisa.gov attack.mitre.org cwe.mitre.org capec.mitre.org owasp.org cheatsheetseries.owasp.org
      www.cvedetails.com api.cvedetails.com vulners.com api.vulners.com otx.alienvault.com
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
      bad = tokens.reject { |tok| in_scope?(host: tok) || intel_source?(host: tok) }
      return nil if bad.empty?

      {
        success: false,
        error: "out_of_scope: #{bad.first}",
        code: 'SCOPE_DENY',
        violating: bad
      }
    end

    # Scope entries a mission may not add on its own: the operator's request
    # is the authorization, so an entry passes only when it is a target the
    # request names, appears literally in the request, is a loopback alias of
    # a loopback target, is a CIDR holding a target IP, or is a subdomain of
    # a target. With no request targets there is nothing to pin against.
    public_class_method def self.unauthorized_scope(opts = {})
      targets = Array(opts[:targets]).map { |t| t.to_s.downcase.strip }.reject(&:empty?)
      return [] if targets.empty?

      request = opts[:request].to_s.downcase
      loopback = targets.any? { |t| t == 'localhost' || scope_ip(text: t)&.loopback? }
      entries = (Array(opts[:scope_cidrs]) + Array(opts[:scope_domains])).map { |e| e.to_s.downcase.strip }.reject(&:empty?)
      entries.reject do |raw|
        entry = raw.sub(/\A\*\./, '')
        next true if targets.include?(entry) || (!entry.empty? && request.match?(/(?<![\w.-])#{Regexp.escape(entry)}(?![\w.-])/))
        next true if loopback && (entry == 'localhost' || scope_ip(text: entry)&.loopback?)

        network = scope_ip(text: raw)
        next true if network && targets.any? { |t| (addr = scope_ip(text: t)) && network.include?(addr) }

        targets.any? { |t| entry.end_with?(".#{t}") }
      end.uniq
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
    private_class_method def self.scope_ip(opts = {})
      IPAddr.new(opts[:text].to_s)
    rescue IPAddr::InvalidAddressError, IPAddr::AddressFamilyError
      nil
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
        rest = strip_payloads(text: expand_shell_vars(text: value)).gsub(%r{[a-z][a-z0-9+.-]*://[^\s"'<>]+}i) do |url|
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
          next if before[/\S*\z/].to_s.match?(URL_TAIL_RX)
          next if CODE_RECEIVERS.include?(tok.split('.').first.to_s.downcase)

          cued = before.match?(NETWORK_CUE_RX)
          next if tok.match?(/[A-Z]/) && !ipv4_token?(token: tok) && !cued
          next unless ipv4_token?(token: tok) || HOST_TLDS.include?(tok.split('.').last.to_s.downcase) || cued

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
      literal_host(host: URI.parse(opts[:url].to_s).hostname.to_s)
    rescue URI::InvalidURIError
      literal_host(host: opts[:url].to_s[%r{\A[a-z][a-z0-9+.-]*://(?:[^@/\s]*@)?\[?([^\]/:?#\s]+)}i, 1].to_s)
    end

    # The literal part of an authority: a shell variable ($p, ${path}) and
    # trailing shell punctuation (a `;` glued to the authority) are not part
    # of the host. A host that is entirely a variable is skipped, not judged.
    private_class_method def self.literal_host(opts = {})
      opts[:host].to_s.split('$', 2).first.to_s.sub(/[;,.:)\]}'"]+\z/, '')
    end

    private_class_method def self.expand_shell_vars(opts = {})
      text = opts[:text].to_s
      text.scan(SHELL_ASSIGN_RX).each do |name, value|
        value = value[1..-2] if value.length >= 2 && ['"', "'"].include?(value[0]) && value[-1] == value[0]
        next if value.start_with?('$(', '`') || value.length > 200

        text = text.gsub(/\$\{#{Regexp.escape(name)}\}|\$#{Regexp.escape(name)}\b/, value)
      end
      text
    rescue StandardError
      opts[:text].to_s
    end

    # Drop the data a command carries to its destination before looking for
    # destinations: header values and bodies (PAYLOAD_FLAG_RX), header
    # values written as code or raw HTTP (HEADER_VALUE_RX), and e-mail
    # addresses that no remote-login client precedes (EMAIL_RX).
    private_class_method def self.strip_payloads(opts = {})
      text = opts[:text].to_s
      text = text.gsub(PAYLOAD_FLAG_RX) { Regexp.last_match.pre_match.match?(HTTP_CLIENT_RX) ? ' ' : Regexp.last_match[0] }
      text = text.gsub(HEADER_VALUE_RX) { "#{Regexp.last_match(1)}#{Regexp.last_match(2)} " }
      text.gsub(EMAIL_RX) do
        match = Regexp.last_match
        "#{match.pre_match}#{match[1]}@".match?(LOGIN_CUE_RX) ? match[0] : ' '
      end
    rescue StandardError
      opts[:text].to_s
    end

    # A public vulnerability-intelligence or reference service is read for
    # context (EPSS, CVSS, advisories, exploits); it is never a target.
    private_class_method def self.intel_source?(opts = {})
      host = opts[:host].to_s.downcase.sub(/\.\z/, '')
      return false if host.empty?

      INTEL_SOURCES.include?(host) || INTEL_SOURCES.any? { |source| host.end_with?(".#{source}") }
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

# Scope entries the request did not name; a mission may not widen its own authorization.
#{self}.unauthorized_scope(
  scope_cidrs: 'optional - Array of CIDR strings a caller wants to add',
  scope_domains: 'optional - Array of host or DNS suffix strings a caller wants to add',
  targets: 'required - Array of hosts the operator request names (Progress ledger targets)',
  request: 'optional - the operator request text; entries quoted in it pass'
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
