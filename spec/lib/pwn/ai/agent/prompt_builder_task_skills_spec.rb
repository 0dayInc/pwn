# frozen_string_literal: true

require 'spec_helper'

# TASK SKILLS: the harness retrieves the skills a request needs before the
# first hop; the model no longer has to know to call skills_recall. The prompt
# also names only the domain tools that are actually offered.
describe PWN::AI::Agent::PromptBuilder, 'task skills and domain tools' do
  include_context 'pwn tmp sandbox'

  let(:request) do
    'Exhaustively analyze the OWASP SecureBank docker application currently running, for vulnerabilities (http://127.0.0.1). ' \
      'Ensure no source code is reviewed (black box). Save a PDF report to /tmp/securebank_pentest/container_pentest-PWN.pdf'
  end

  let(:catalog) do
    body = "# Web Application Penetration Testing\n\nUse when the surface is an HTTP app or API.\n\n## Procedure\n\n1. Map the app.\n2. Prove each finding with one request/response pair.\n"
    {
      'web-application-penetration-testing': {
        type: :instruction, format: :agentskills, path: '/fixture/SKILL.md', dir: '/fixture',
        content: "---\nname: web-application-penetration-testing\ndescription: Test web apps and APIs with OWASP WSTG, Burp, and TransparentBrowser.\n---\n#{body}",
        description: 'Test web apps and APIs with OWASP WSTG, Burp, and TransparentBrowser.', frontmatter: {}, references: [], allowed_tools: %w[pwn terminal]
      },
      'apple-reminders': {
        type: :instruction, format: :agentskills, path: '/fixture2/SKILL.md', dir: '/fixture2',
        content: "---\nname: apple-reminders\ndescription: Apple Reminders via remindctl.\n---\n# Reminders\n\nAdd a reminder.\n",
        description: 'Apple Reminders via remindctl: add, list, complete.', frontmatter: {}, references: [], allowed_tools: %w[terminal]
      }
    }
  end

  before do
    allow(Dir).to receive(:home).and_return(@tmp)
    stub_const('PWN::AI::Agent::Metrics::MISSION_FILE', File.join(@tmp, 'mission_metrics.jsonl'))
    stub_const('PWN::AI::Skills', catalog)
    PWN::AI::Agent::SkillLoader.reset!
    Thread.current[:pwn_mission_counters] = nil
  end

  after do
    PWN::AI::Agent::SkillLoader.reset!
    Thread.current[:pwn_mission_counters] = nil
  end

  it 'loads the matching skill text into a dynamic TASK SKILLS block and records the names for the ledger' do
    prompt = described_class.build(request: request, intent: :act)
    expect(prompt).to include('TASK SKILLS (loaded for this request')
    expect(prompt).to include('## web-application-penetration-testing (domain, match')
    expect(prompt).to include('Prove each finding with one request/response pair')
    expect(prompt).not_to include('apple-reminders')
    expect(prompt.index('TASK SKILLS')).to be > prompt.index('SKILLS CATALOG')
    expect(PWN::AI::Agent::SkillLoader.loaded).to eq(%w[web-application-penetration-testing])
    parts = PWN::AI::Agent::PromptCache.split_system(text: prompt)
    expect(parts[:static]).not_to include('TASK SKILLS')
    expect(parts[:dynamic]).to include('TASK SKILLS')
  end

  it 'reuses the retrieval for the same request and honours ai.agent.skill_rag.enabled' do
    expect(PWN::AI::Agent::SkillLoader).to receive(:load).once.and_call_original
    2.times { described_class.build(request: request, intent: :act) }
    @agent_cfg[:skill_rag] = { enabled: false }
    expect(described_class.build(request: request, intent: :act)).not_to include('TASK SKILLS')
  end

  it 'sizes the block per engine and lets ai.agent.skill_rag override the counts' do
    local = described_class.budget
    expect(local).to include(skills: 6_000, skills_top_k: 2, skills_module_k: 1)
    @agent_cfg[:skill_rag] = { enabled: true, top_k: 4, module_k: 0, budget_bytes: 9_000 }
    expect(described_class.budget).to include(skills: 9_000, skills_top_k: 4, skills_module_k: 0)
  end

  it 'names the domain tools offered for the request and the host toolchain, and stays silent for plain requests' do
    allow(PWN::Runtime::DetectOS).to receive(:living_off_the_land).and_return(native: %w[nmap nikto curl ls])
    prompt = described_class.build(request: request, intent: :act)
    line = prompt[/DOMAIN TOOLS offered for this request[^\n]*/]
    expect(line).to include('(pentest, reporting)', 'nmap_scan', 'finding_record', 'finding_report', 'verify')
    expect(line).to include('Evidence chain: engagement_open once')
    expect(line).to include('HOST TOOLCHAIN present: nmap, nikto, curl.')
    expect(line).to include('absent: masscan')
    expect(prompt).not_to include('DOMAIN TOOLS for pentest/RE')
    expect(described_class.build(request: 'Summarize the README in this directory', intent: :act)).not_to include('DOMAIN TOOLS')
  end

  it 'keeps thin prompts free of retrieved skills' do
    expect(described_class.build(request: request, mode: :conversation)).not_to include('TASK SKILLS')
    expect(PWN::AI::Agent::SkillLoader.loaded).to eq([])
  end
end
