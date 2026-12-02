# frozen_string_literal: true

require 'spec_helper'
require 'digest'
require 'json'
require 'pdf/reader'

describe PWN::Reports::Engagement do
  include_context 'pwn tmp sandbox'

  let(:rows) do
    [
      { id: 'F-1', title: 'Fixture command injection', severity: 'high', poc: 'curl http://127.0.0.1/ping?host=;id',
        verification_status: 'reproduced', reproduction_steps: ['Start the fixture service', 'Send the payload'] },
      { id: 'F-2', title: 'Fixture verbose banner', severity: 'low', poc: 'nc 127.0.0.1 2222' },
      { id: 'F-3', title: 'Other engagement row', severity: 'critical', engagement_id: 'other' }
    ]
  end

  before do
    stub_const('PWN::Triage::Findings::FILE', File.join(@tmp, 'findings.jsonl'))
  end

  it 'writes a pdf exactly at the requested absolute path and reports its bytes and sha256' do
    path = File.join(@tmp, 'securebank_pentest', 'nested', 'container_pentest-PWN.pdf')
    expect(File.exist?(File.dirname(path))).to be(false)
    report = described_class.render(format: 'pdf', path: path, findings: rows, engagement: 'lab')
    expect(report.keys).to contain_exactly(:path, :format, :bytes, :sha256)
    expect(report[:path]).to eq(path)
    expect(report[:format]).to eq('pdf')
    bytes = File.binread(path)
    expect(bytes.start_with?('%PDF-')).to be(true)
    expect(bytes.bytesize).to be > 500
    expect(report[:bytes]).to eq(bytes.bytesize)
    expect(report[:sha256]).to eq(Digest::SHA256.hexdigest(bytes))
    text = PDF::Reader.new(path).pages.map(&:text).join("\n")
    expect(text).to include('Engagement lab', 'F-1: Fixture command injection', 'F-2: Fixture verbose banner')
    expect(text).not_to include('Other engagement row')
    expect(text.index('F-1: Fixture command injection')).to be < text.index('F-2: Fixture verbose banner')
  end

  it 'still renders md, html, and json at an explicit path and returns the same shape' do
    { 'md' => '# Engagement lab', 'html' => '<', 'json' => '"findings"' }.each do |fmt, marker|
      path = File.join(@tmp, 'out', "report.#{fmt}")
      report = described_class.render(format: fmt, path: path, findings: rows, engagement: 'lab')
      expect(report.keys).to contain_exactly(:path, :format, :bytes, :sha256)
      expect(report).to include(path: path, format: fmt, bytes: File.size(path))
      expect(File.read(path)).to include(marker, 'Fixture command injection')
      expect(report[:sha256]).to eq(Digest::SHA256.file(path).hexdigest)
    end
    expect(JSON.parse(File.read(File.join(@tmp, 'out', 'report.json')))['findings'].map { |row| row['id'] }).to eq(%w[F-1 F-2])
  end

  it 'falls back to dir_path and report_name for every format, including pdf' do
    report = described_class.render(format: 'pdf', dir_path: File.join(@tmp, 'exports'), report_name: 'engagement', findings: rows)
    expect(report[:path]).to eq(File.join(@tmp, 'exports', 'engagement.pdf'))
    expect(File.binread(report[:path]).start_with?('%PDF-')).to be(true)
    markdown = described_class.render(dir_path: File.join(@tmp, 'exports'), findings: rows)
    expect(markdown).to include(path: File.join(@tmp, 'exports', 'engagement-default.md'), format: 'md')
    expect(markdown[:sha256]).to eq(Digest::SHA256.file(markdown[:path]).hexdigest)
  end

  it 'infers the format from the path extension and accepts markdown as an alias for md' do
    inferred = described_class.render(path: File.join(@tmp, 'inferred.pdf'), findings: rows)
    expect(inferred[:format]).to eq('pdf')
    expect(File.binread(inferred[:path]).start_with?('%PDF-')).to be(true)
    alias_report = described_class.render(format: 'markdown', path: File.join(@tmp, 'alias.md'), findings: rows)
    expect(alias_report[:format]).to eq('md')
  end

  it 'rejects relative, empty, directory, mismatched, and unknown-format paths with clear errors' do
    expect { described_class.render(format: 'pdf', path: 'relative/report.pdf', findings: rows) }
      .to raise_error(ArgumentError, %r{absolute output file path.*relative/report\.pdf})
    expect { described_class.render(format: 'pdf', path: '', findings: rows) }
      .to raise_error(ArgumentError, /absolute output file path/)
    expect { described_class.render(format: 'pdf', path: "#{@tmp}/", findings: rows) }
      .to raise_error(ArgumentError, /not a directory/)
    expect { described_class.render(format: 'pdf', path: File.join(@tmp, 'report.html'), findings: rows) }
      .to raise_error(ArgumentError, /extension \.html does not match format pdf/)
    expect { described_class.render(format: 'docx', path: File.join(@tmp, 'report.docx'), findings: rows) }
      .to raise_error(ArgumentError, /format must be one of md, html, json, pdf/)
    expect(Dir.children(@tmp)).not_to include('report.html', 'report.docx')
  end

  it 'reads the sandboxed findings store when findings are not supplied' do
    File.write(PWN::Triage::Findings::FILE, [
      JSON.generate(id: 'S-1', title: 'Stored default finding', severity: 'medium'),
      JSON.generate(id: 'S-2', title: 'Stored lab finding', severity: 'high', engagement_id: 'lab')
    ].join("\n"))
    expect(described_class.findings.map { |row| row[:id] }).to eq(%w[S-1])
    expect(described_class.findings(engagement: 'lab').map { |row| row[:id] }).to eq(%w[S-2])
    report = described_class.render(format: 'pdf', path: File.join(@tmp, 'stored.pdf'), engagement: 'lab')
    text = PDF::Reader.new(report[:path]).pages.map(&:text).join("\n")
    expect(text).to include('S-2: Stored lab finding')
    expect(text).not_to include('Stored default finding')
  end

  it 'keeps refusing to print high or critical for an unverified linked pair in pdf' do
    linked = [
      { id: 'A', title: 'Unverified source', severity: 'high', enables: ['B'] },
      { id: 'B', title: 'Unverified sink', severity: 'critical' }
    ]
    path = File.join(@tmp, 'refused.pdf')
    expect { described_class.render(format: 'pdf', path: path, findings: linked) }
      .to raise_error(ArgumentError, /refusing to print high or critical for an unverified linked pair/)
    expect(File.exist?(path)).to be(false)
  end
end
