# frozen_string_literal: true

require 'spec_helper'
require 'digest'
require 'json'
require 'json_schemer'

describe 'PWN::AI::Agent::Tools finding_report' do
  include_context 'pwn tmp sandbox'

  before(:all) do
    PWN::AI::Agent::Registry.discover(force: true)
    load '/opt/pwn/lib/pwn/ai/agent/tools/finding_record.rb'
  end

  let(:tool) { PWN::AI::Agent::Registry.lookup(name: 'finding_report') }
  let(:validator) { JSONSchemer.schema(JSON.parse(JSON.generate(tool.schema[:parameters]))) }

  before do
    stub_const('PWN::Triage::Findings::FILE', File.join(@tmp, 'findings.jsonl'))
    File.write(PWN::Triage::Findings::FILE, [
      JSON.generate(id: 'D-1', title: 'Default fixture finding', severity: 'medium', poc: 'curl http://127.0.0.1/'),
      JSON.generate(id: 'L-1', title: 'Lab fixture finding', severity: 'high', engagement_id: 'lab', poc: 'nc 127.0.0.1 2222'),
      JSON.generate(id: 'L-2', title: 'Second lab finding', severity: 'low', engagement_id: 'lab')
    ].join("\n"))
  end

  it 'offers format, path, dir_path, report_name, and engagement without making any of them required' do
    props = tool.schema[:parameters][:properties]
    expect(props.keys).to contain_exactly(:format, :path, :dir_path, :report_name, :engagement)
    expect(props[:format][:enum]).to eq(%w[list md html json pdf])
    expect(tool.schema[:parameters][:required]).to be_empty
    expect(validator.valid?({})).to be(true)
    expect(validator.valid?({ 'format' => 'pdf', 'path' => '/tmp/fixture/report.pdf' })).to be(true)
    expect(validator.valid?({ 'format' => 'docx' })).to be(false)
    expect(tool.schema[:description]).to include('pdf', 'path')
  end

  it 'keeps listing the recorded finding rows by default and for format list' do
    rows = tool.handler.call({})
    expect(rows).to eq(PWN::Triage::Findings.report)
    expect(rows.map { |row| row[:id] }).to eq(%w[D-1 L-1 L-2])
    expect(tool.handler.call('format' => 'list')).to eq(rows)
    expect(tool.handler.call('format' => 'list', 'engagement' => 'lab').map { |row| row[:id] }).to eq(%w[L-1 L-2])
    expect(Dir.glob(File.join(@tmp, '**', '*.{md,html,json,pdf}'))).to be_empty
  end

  it 'writes the pdf deliverable at the exact path and returns a sha256 that matches the bytes' do
    path = File.join(@tmp, 'webapp_pentest', 'pentest-report.pdf')
    result = tool.handler.call('format' => 'pdf', 'path' => path, 'engagement' => 'lab')
    expect(result.keys).to contain_exactly(:path, :format, :bytes, :sha256, :findings, :engagement, :reproduced, :unverified)
    expect(result).to include(path: path, format: 'pdf', findings: 2, engagement: 'lab', reproduced: 0, unverified: 2)
    bytes = File.binread(path)
    expect(bytes.start_with?('%PDF-')).to be(true)
    expect(bytes.bytesize).to be > 500
    expect(result[:bytes]).to eq(bytes.bytesize)
    expect(result[:sha256]).to eq(Digest::SHA256.hexdigest(bytes))
    expect(bytes).to include('Lab fixture finding', 'Second lab finding')
    expect(bytes).not_to include('Default fixture finding')
  end

  it 'renders md, html, and json through the registered tool and infers the format from the path' do
    %w[md html json].each do |fmt|
      result = tool.handler.call('format' => fmt, 'path' => File.join(@tmp, 'out', "report.#{fmt}"))
      expect(result).to include(path: File.join(@tmp, 'out', "report.#{fmt}"), format: fmt, findings: 1)
      expect(result[:sha256]).to eq(Digest::SHA256.file(result[:path]).hexdigest)
      expect(File.read(result[:path])).to include('Default fixture finding')
    end
    inferred = tool.handler.call('path' => File.join(@tmp, 'out', 'inferred.pdf'))
    expect(inferred).to include(format: 'pdf', findings: 1)
    expect(File.binread(inferred[:path]).start_with?('%PDF-')).to be(true)
    named = tool.handler.call('format' => 'json', 'dir_path' => File.join(@tmp, 'exports'), 'report_name' => 'weekly', 'engagement' => 'lab')
    expect(named).to include(path: File.join(@tmp, 'exports', 'weekly.json'), format: 'json', findings: 2)
  end

  it 'rejects a relative or empty path with a clear error, also through Dispatch' do
    expect { tool.handler.call('format' => 'pdf', 'path' => 'reports/out.pdf') }
      .to raise_error(ArgumentError, %r{path must be an absolute output file path.*reports/out\.pdf})
    expect { tool.handler.call('format' => 'pdf', 'path' => '') }.to raise_error(ArgumentError, /absolute output file path/)
    expect { tool.handler.call('path' => '') }.to raise_error(ArgumentError, /absolute output file path/)
    dispatched = JSON.parse(PWN::AI::Agent::Dispatch.call(
                              tool_call: { function: { name: 'finding_report', arguments: JSON.generate(format: 'pdf', path: 'reports/out.pdf') } },
                              scope_path: File.join(@tmp, 'absent.yaml'), session_id: 'fixture'
                            ), symbolize_names: true)
    expect(dispatched[:success]).to be(false)
    expect(dispatched[:error]).to include('ArgumentError', 'absolute output file path')
    expect(Dir.glob(File.join(@tmp, '**', '*.pdf'))).to be_empty
    expect(File.exist?(File.expand_path('reports/out.pdf'))).to be(false)
  end

  it 'delivers the pdf through Dispatch with the verifiable digest in the tool result' do
    path = File.join(@tmp, 'dispatch', 'engagement.pdf')
    dispatched = JSON.parse(PWN::AI::Agent::Dispatch.call(
                              tool_call: { function: { name: 'finding_report', arguments: JSON.generate(format: 'pdf', path: path, engagement: 'lab') } },
                              scope_path: File.join(@tmp, 'absent.yaml'), session_id: 'fixture'
                            ), symbolize_names: true)
    expect(dispatched[:success]).to be(true)
    expect(dispatched[:result]).to include(path: path, format: 'pdf', findings: 2, bytes: File.size(path))
    expect(dispatched.dig(:result, :sha256)).to eq(Digest::SHA256.file(path).hexdigest)
  end
end
