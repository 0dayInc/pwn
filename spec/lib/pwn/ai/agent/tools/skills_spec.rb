# frozen_string_literal: true

require 'spec_helper'
require 'tmpdir'

describe 'PWN::AI::Agent::Tools skills' do
  before(:all) { PWN::AI::Agent::Registry.discover }

  it 'registers the skill_list tool' do
    expect(PWN::AI::Agent::Registry.lookup(name: 'skill_list')).not_to be_nil
  end

  it 'registers the skills_recall tool' do
    expect(PWN::AI::Agent::Registry.lookup(name: 'skills_recall')).not_to be_nil
  end

  it 'registers the skills_update tool' do
    expect(PWN::AI::Agent::Registry.lookup(name: 'skills_update')).not_to be_nil
  end

  it 'registers the skill_migrate_legacy tool' do
    expect(PWN::AI::Agent::Registry.lookup(name: 'skill_migrate_legacy')).not_to be_nil
  end

  describe 'saving to an operator-named library through Dispatch', :requires_landlock do
    include_context 'pwn tmp sandbox'

    %w[skill_create skills_create].each do |tool|
      it "persists the document returned by #{tool}" do
        previous = Thread.current[:pwn_request_runtime]
        allow(Dir).to receive(:home).and_return(File.join(@tmp, 'home'))
        root = PWN::Config::Mgmt.pwn_skills_path
        Thread.current[:pwn_request_runtime] = PWN::AI::Agent::RequestRuntime.new(request: "Save the meeting notes skill under #{root}", session_id: 'save-notes', trace: false, retrieve: false)
        args = { name: 'meeting-notes', content: 'Record the decisions.' }
        args[:confirm] = true if tool == 'skills_create'
        row = JSON.parse(PWN::AI::Agent::Dispatch.call(tool_call: { function: { name: tool, arguments: JSON.generate(args) } }))
        path = File.join(root, 'meeting-notes', 'SKILL.md')
        expect(row).to include('success' => true, 'result' => include('saved' => true, 'path' => path))
        doc = PWN::Config::Mgmt.parse_skill_frontmatter(content: File.binread(path))
        expect(doc[:frontmatter]['name']).to eq('meeting-notes')
        expect(doc[:body].strip).to eq('Record the decisions.')
      ensure
        Thread.current[:pwn_request_runtime] = previous
      end
    end
  end

  describe 'agentskills.io conformance' do
    before do
      @prev = defined?(PWN::AI::Skills) ? PWN::AI::Skills : nil
      @root = Dir.mktmpdir('pwn_skills_tool_spec')
      allow(PWN::Config::Mgmt).to receive(:pwn_skills_path).and_return(@root)
    end

    after do
      FileUtils.rm_rf(@root) if @root
      PWN::AI.send(:remove_const, :Skills) if PWN::AI.const_defined?(:Skills, false)
      PWN::AI.const_set(:Skills, @prev.freeze) if @prev
    end

    let(:create) { PWN::AI::Agent::Registry.lookup(name: 'skill_create')[:handler] }
    let(:addref) { PWN::AI::Agent::Registry.lookup(name: 'skill_add_reference')[:handler] }
    let(:delete) { PWN::AI::Agent::Registry.lookup(name: 'skill_delete')[:handler] }
    let(:list)   { PWN::AI::Agent::Registry.lookup(name: 'skill_list')[:handler] }
    let(:view)   { PWN::AI::Agent::Registry.lookup(name: 'skill_view')[:handler] }
    let(:recall) { PWN::AI::Agent::Registry.lookup(name: 'skills_recall')[:handler] }
    let(:update) { PWN::AI::Agent::Registry.lookup(name: 'skills_update')[:handler] }

    it 'skills_recall ranks matching skills by query and skips non-matches' do
      create.call(name: 'browser-dump', description: 'Dump links via TransparentBrowser.', content: "open once, dump_links, close once\n")
      create.call(name: 'unrelated', description: 'Something else entirely.', content: "no overlap here\n")
      hits = recall.call(query: 'TransparentBrowser dump_links', limit: 8)
      expect(hits).to be_an(Array)
      expect(hits).not_to be_empty
      names = hits.map { |h| h[:name].to_s }
      expect(names).to include('browser-dump')
      expect(names).not_to include('unrelated')
    end

    it 'skills_recall with no query returns the bundled catalog, not a mixed dump' do
      create.call(name: 'osint', description: 'Drive extro_osint.', content: "osint body\n")
      create.call(name: 'third-party-dump', description: 'Not the pwn-ai catalog.', content: "dump\n")
      hits = recall.call(query: '', limit: 50)
      expect(hits).to be_a(Hash)
      names = Array(hits[:catalog]).map { |h| h[:name].to_s }
      expect(names).to include('osint')
      expect(names).not_to include('third-party-dump')
      expect(hits[:other_installed].to_i).to be >= 1
    end

    it 'skills_update folds an RL lesson into an existing skill without creating one' do
      create.call(name: 'osint', description: 'Drive extro_osint.', content: "# OSINT\nCollect from public sources.\n")
      out = update.call(name: 'osint', lesson: 'Prefer sitemap.xml over infinite scroll for Wix blogs.')
      expect(out[:updated]).to eq true
      body = File.read(out[:path])
      expect(body).to include('## RL feedback')
      expect(body).to include('Prefer sitemap.xml over infinite scroll')
      expect(body).to include('Collect from public sources')
      again = update.call(name: 'osint', lesson: 'Prefer sitemap.xml over infinite scroll for Wix blogs.')
      expect(again[:updated]).to eq false
      expect(again[:reason]).to eq('already folded')
    end

    it 'skill_create writes <name>/SKILL.md with required name+description frontmatter' do
      out = create.call(name: 'Recon Quick_Scan', description: 'Fast host triage.', content: "# Recon\nnmap -T4 -F {t}\n", references: ['T1046'])
      expect(out[:saved]).to be true
      expect(out[:name]).to eq('recon-quick-scan')
      expect(out[:path]).to eq(File.join(@root, 'recon-quick-scan', 'SKILL.md'))
      expect(File).to exist(out[:path])

      fm = PWN::Config::Mgmt.parse_skill_frontmatter(content: File.read(out[:path]))[:frontmatter]
      expect(fm['name']).to eq('recon-quick-scan')
      expect(fm['description']).to eq('Fast host triage.')
      expect(fm.dig('metadata', 'references')).to include('T1046')
    end

    it 'skill_create derives description from body when omitted' do
      out = create.call(name: 'no-desc', content: "# Heading\nFirst real line becomes the description.\n")
      fm  = PWN::Config::Mgmt.parse_skill_frontmatter(content: File.read(out[:path]))[:frontmatter]
      expect(fm['description']).to eq('First real line becomes the description.')
    end

    it 'sanitises names to [a-z0-9-]{1,64} with no edge/double hyphens' do
      expect(PWN::Config::Mgmt.sanitize_skill_name(name: '__Foo  Bar__')).to eq('foo-bar')
      expect(PWN::Config::Mgmt.sanitize_skill_name(name: '-a--b-')).to eq('a-b')
      expect(PWN::Config::Mgmt.sanitize_skill_name(name: 'x' * 200).length).to be <= 64
      expect { PWN::Config::Mgmt.sanitize_skill_name(name: '!!!') }.to raise_error(ArgumentError)
    end

    it 'skill_add_reference rewrites frontmatter metadata.references on an agentskills entry' do
      create.call(name: 'ref-skill', description: 'd', content: "body\n", references: ['CWE-79'])
      res = addref.call(name: 'ref-skill', references: %w[CWE-89 CWE-79])
      expect(res[:added]).to eq(['CWE-89'])
      expect(res[:references]).to include('CWE-79', 'CWE-89')
      fm = PWN::Config::Mgmt.parse_skill_frontmatter(content: File.read(res[:path]))[:frontmatter]
      expect(fm.dig('metadata', 'references')).to include('CWE-79', 'CWE-89')
    end

    it 'skill_delete removes the whole skill directory' do
      out = create.call(name: 'doomed', description: 'd', content: "body\n")
      dir = File.dirname(out[:path])
      expect(Dir).to exist(dir)
      delete.call(name: 'doomed')
      expect(Dir).not_to exist(dir)
    end

    it 'skill_list / skill_view surface description and format' do
      create.call(name: 'listed', description: 'Shows in the index.', content: "body\n")
      row = list.call({}).find { |r| r[:name] == :listed }
      expect(row[:description]).to eq('Shows in the index.')
      expect(row[:format]).to eq(:agentskills)
      v = view.call(name: 'listed')
      expect(v[:description]).to eq('Shows in the index.')
      expect(v[:frontmatter]['name']).to eq('listed')
    end

    it 'still loads legacy flat *.md alongside directory skills' do
      File.write(File.join(@root, 'oldflat.md'), "# Old\nlegacy body\n")
      create.call(name: 'newdir', description: 'd', content: "body\n")
      sk = PWN::Config::Mgmt.load_skills(pwn_skills_path: @root)
      expect(sk[:oldflat][:format]).to eq(:legacy)
      expect(sk[:newdir][:format]).to eq(:agentskills)
    end
  end
end
