# frozen_string_literal: true

require 'digest'
require 'fileutils'

module PWN
  module Reports
    # Compile engagement findings into a client-ready Markdown, HTML, JSON, or PDF report.
    module Engagement
      FORMATS = %w[md html json pdf].freeze
      FORMAT_ALIASES = { 'markdown' => 'md', 'htm' => 'html' }.freeze
      EXTENSION_FORMATS = { '.md' => 'md', '.markdown' => 'md', '.html' => 'html', '.htm' => 'html', '.json' => 'json', '.pdf' => 'pdf' }.freeze

      # Write one report file and return path, format, bytes, and sha256 of what was written.
      public_class_method def self.render(opts = {})
        fmt = resolve_format(format: opts[:format], path: opts[:path])
        target = opts[:path].nil? ? default_target(opts) : explicit_target(path: opts[:path])
        out = writer(format: fmt).generate(target.merge(results_hash: payload(opts)))
        bytes = File.binread(out)
        { path: out, format: fmt, bytes: bytes.bytesize, sha256: Digest::SHA256.hexdigest(bytes) }
      end

      # Write the markdown, html, and json reports side by side under one directory.
      public_class_method def self.generate(opts = {})
        report = payload(opts)
        target = default_target(dir_path: opts[:dir_path], report_name: opts[:report_name], engagement: opts[:engagement], name: opts[:name])
        {
          markdown: PWN::Reports::Format::Markdown.generate(target.merge(results_hash: report)),
          html: PWN::Reports::Format::HTML.generate(target.merge(results_hash: report)),
          json: PWN::Reports::Format::JSON.generate(target.merge(results_hash: report))
        }
      end

      # Select the findings that belong to one engagement, most severe first.
      public_class_method def self.findings(opts = {})
        name = engagement_name(opts)
        rows = if opts[:findings]
                 Array(opts[:findings]).select do |row|
                   engagement = (row[:engagement_id] || row['engagement_id']).to_s
                   engagement.empty? || engagement == name
                 end
               elsif defined?(PWN::Triage::Findings)
                 PWN::Triage::Findings.report.select do |row|
                   engagement = (row[:engagement_id] || row['engagement_id']).to_s
                   engagement == name || (name == 'default' && engagement.empty?)
                 end
               else
                 []
               end
        rows.sort_by { |row| -severity_rank(row: row) }
      end

      private_class_method def self.engagement_name(opts = {})
        (opts[:engagement] || opts[:name] || 'default').to_s
      end

      private_class_method def self.payload(opts = {})
        name = engagement_name(engagement: opts[:engagement], name: opts[:name])
        rows = findings(opts)
        {
          title: "Engagement #{name}",
          findings: rows,
          summary: { count: rows.length, critical: rows.count { |row| (row[:severity] || row['severity']).to_s == 'critical' } }
        }
      end

      private_class_method def self.resolve_format(opts = {})
        fmt = opts[:format].to_s.strip.downcase.sub(/\A\./, '')
        fmt = FORMAT_ALIASES.fetch(fmt, fmt)
        inferred = EXTENSION_FORMATS[File.extname(opts[:path].to_s).downcase]
        fmt = inferred || 'md' if fmt.empty?
        raise ArgumentError, "format must be one of #{FORMATS.join(', ')} (got #{opts[:format].inspect})" unless FORMATS.include?(fmt)
        raise ArgumentError, "path extension #{File.extname(opts[:path].to_s)} does not match format #{fmt}; rename the file or change format" if inferred && inferred != fmt

        fmt
      end

      private_class_method def self.explicit_target(opts = {})
        path = opts[:path].to_s
        raise ArgumentError, "path must be an absolute output file path such as /tmp/engagement/report.pdf (got #{path.inspect})" unless File.absolute_path?(path)
        raise ArgumentError, "path must name a file, not a directory (got #{path.inspect})" if path.end_with?('/') || File.directory?(path)

        FileUtils.mkdir_p(File.dirname(path))
        { path: path }
      end

      private_class_method def self.default_target(opts = {})
        dir = opts[:dir_path].to_s
        dir = File.join(Dir.home, '.pwn', 'exports') if dir.empty?
        report_name = opts[:report_name].to_s
        report_name = "engagement-#{engagement_name(opts)}" if report_name.empty?
        { dir_path: dir, report_name: report_name }
      end

      private_class_method def self.writer(opts = {})
        case opts[:format]
        when 'html' then PWN::Reports::Format::HTML
        when 'json' then PWN::Reports::Format::JSON
        when 'pdf' then PWN::Reports::Format::PDF
        else PWN::Reports::Format::Markdown
        end
      end

      private_class_method def self.severity_rank(opts = {})
        row = opts[:row]
        row = {} unless row.is_a?(Hash)
        sev = (row[:severity] || row['severity']).to_s
        { 'critical' => 4, 'high' => 3, 'medium' => 2, 'low' => 1 }[sev] || 0
      end

      public_class_method def self.authors
        "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
      end

      public_class_method def self.help
        puts "USAGE:
          # Write one report file (md, html, json, or pdf) and return path, format, bytes, and sha256.
          #{self}.render(
            format: 'optional - md, html, json, or pdf; inferred from the path extension when omitted, otherwise md',
            path: 'optional - absolute output file such as /tmp/engagement/report.pdf; parent directories are created and the file is written exactly there (overrides dir_path and report_name)',
            dir_path: 'optional - output directory used when path is omitted (defaults to ~/.pwn/exports)',
            report_name: 'optional - output basename without extension used when path is omitted (defaults to engagement-<engagement>)',
            engagement: 'optional - engagement name whose findings are reported (defaults to default)',
            name: 'optional - alias for engagement when that key is not supplied',
            findings: 'optional - Array of finding hashes to report instead of reading PWN::Triage::Findings.report'
          )

          # Write the markdown, html, and json reports side by side and return their paths.
          #{self}.generate(
            engagement: 'optional - engagement name whose findings are reported (defaults to default)',
            name: 'optional - alias for engagement when that key is not supplied',
            findings: 'optional - Array of finding hashes to report instead of reading PWN::Triage::Findings.report',
            dir_path: 'optional - output directory for the three files (defaults to ~/.pwn/exports)',
            report_name: 'optional - output basename without extension shared by the three files (defaults to engagement-<engagement>)'
          )

          # Select the findings of one engagement, most severe first.
          #{self}.findings(
            engagement: 'optional - engagement name whose findings are selected (defaults to default)',
            name: 'optional - alias for engagement when that key is not supplied',
            findings: 'optional - Array of finding hashes to filter instead of reading PWN::Triage::Findings.report'
          )

          # Print the AUTHOR(S) string for this module.
          #{self}.authors
        "
        constants.sort
      end
    end
  end
end
