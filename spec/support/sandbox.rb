# frozen_string_literal: true

require 'tmpdir'
require 'fileutils'

# Cron installs and polls maintenance state beside cron/, not inside it.
RSpec.shared_context 'isolated cron store' do
  around do |example|
    previous_home, previous_cron = ENV.values_at('HOME', 'PWN_CRON_DIR')
    Dir.mktmpdir('pwn-cron-spec-') do |home|
      @root = File.join(home, '.pwn')
      @tmp = File.join(@root, 'cron')
      FileUtils.mkdir_p(@tmp)
      example.run
    ensure
      ENV['PWN_CRON_DIR'] = previous_cron
      ENV['HOME'] = previous_home
    end
  end

  before do
    stub_const('PWN::AI::Cron::CRON_DIR', @tmp)
    stub_const('PWN::AI::Cron::JOBS_FILE', File.join(@tmp, 'jobs.yml'))
    stub_const('PWN::AI::Cron::PID_FILE', File.join(@tmp, 'worker.pid'))
    stub_const('PWN::AI::Cron::WORKER_LOG', File.join(@tmp, 'worker.log'))
    ENV['HOME'] = File.dirname(@root)
    ENV['PWN_CRON_DIR'] = @tmp
  end
end

RSpec.configure { |config| config.include_context 'isolated cron store', :isolated_cron_store }

# ─────────────────────────────────────────────────────────────────────────────
#  shared_context 'pwn tmp sandbox'
#
#  Extracts the Dir.mktmpdir + stub_const + PWN::Config::Env dance already used by
#  spec/integration/reinforced_feedback_loop_spec.rb so every functional
#  integration spec is 3 lines of setup:
#
#    RSpec.describe '...' do
#      include_context 'pwn tmp sandbox'
#      it { ... }
#    end
#
#  Registered persistence constants are redirected into a per-example tmpdir,
#  module_reflection is forced OFF, MemoryIndex is disabled, and Extrospection
#  ambient probes are stubbed. Tests must also isolate new path constants and
#  dynamically resolved home paths before exercising their writers.
# ─────────────────────────────────────────────────────────────────────────────

RSpec.shared_context 'pwn tmp sandbox' do
  before do
    @tmp = Dir.mktmpdir('pwn_spec_sandbox')

    # Map every path constant → @tmp iff the owning const/module is loaded.
    # (guarded so a spec that doesn't touch e.g. Reward doesn't pay for it)
    {
      'PWN::AI::Sessions::SESSIONS_DIR' => 'sessions',
      'PWN::AI::Memory::MEMORY_FILE' => 'memory.json',
      'PWN::AI::Cron::CRON_DIR' => 'cron',
      'PWN::AI::Cron::JOBS_FILE' => File.join('cron', 'jobs.yml'),
      'PWN::AI::Cron::PID_FILE' => File.join('cron', 'worker.pid'),
      'PWN::AI::Cron::WORKER_LOG' => File.join('cron', 'worker.log'),
      'PWN::AI::Agent::Learning::Learning::LEARNING_FILE' => 'learning.jsonl',
      'PWN::AI::Agent::Learning::Learning::FINETUNE_DIR' => 'finetune',
      'PWN::AI::Agent::Metrics::METRICS_FILE' => 'metrics.json',
      'PWN::AI::Agent::Metrics::MISSION_FILE' => 'mission_metrics.jsonl',
      'PWN::AI::Agent::Metrics::TOOL_METRICS_FILE' => File.join('logs', 'tool_metrics.jsonl'),
      'PWN::AI::Agent::Learning::Mistakes::MISTAKES_FILE' => 'mistakes.json',
      'PWN::AI::Agent::Learning::Reward::PREFERENCES_FILE' => 'preferences.jsonl',
      'PWN::AI::Agent::Learning::Reward::SENTINEL_FILE' => 'sentinel.json',
      'PWN::AI::Agent::Learning::Reward::DPO_DIR' => 'finetune',
      'PWN::AI::Agent::Learning::Curriculum::CURRICULUM_DIR' => 'curriculum',
      'PWN::AI::Agent::Learning::Curriculum::COOLDOWN_FILE' => File.join('curriculum', 'cooldown.json'),
      'PWN::AI::Agent::Learning::Curriculum::MODELS_FILE' => File.join('curriculum', 'models.json'),
      'PWN::AI::Agent::Learning::Curriculum::KPI_FILE' => 'curriculum_kpi.jsonl',
      'PWN::AI::Agent::Learning::Curriculum::DPO_DIR_CONST' => 'finetune',
      'PWN::AI::Agent::Policy::POLICY_FILE' => 'policy.json',
      'PWN::AI::Agent::Policy::TRAJECTORY_FILE' => 'policy_traj.jsonl',
      'PWN::AI::Agent::Extrospection::EXTRO_FILE' => 'extrospection.json',
      'PWN::AI::Agent::Swarm::AGENTS_FILE' => 'agents.yml',
      'PWN::AI::Agent::Swarm::SWARM_ROOT' => 'swarm',
      'PWN::AI::Agent::Mission::ROOT' => 'missions',
      'PWN::AI::Agent::Progress::MISSIONS_DIR' => 'progress',
      'PWN::AI::Agent::OpenGoal::GOAL_FILE' => 'open_goal.json',
      'PWN::Triage::Findings::FILE' => 'findings.jsonl',
      'PWN::Triage::Findings::DRAFTS_FILE' => 'finding_drafts.jsonl'
    }.each do |const, rel|
      owner = const.split('::')[0..-2].join('::')
      stub_const(const, File.join(@tmp, rel)) if Object.const_defined?(owner)
    end
    stub_const('PWN::AI::Memory::Index::INDEX_FILE', File.join(@tmp, 'memory.idx')) if defined?(PWN::AI::Memory::Index)
    if defined?(PWN::Config::Migrate)
      stub_const('PWN::Config::Migrate::PWN_ROOT', @tmp)
      stub_const('PWN::Config::Migrate::SCHEMA_FILE', File.join(@tmp, '.schema'))
      stub_const('PWN::Config::Migrate::BACKUP_ROOT', File.join(@tmp, 'backup'))
      stub_const('PWN::Config::Migrate::QUARANTINE_DIR', File.join(@tmp, 'quarantine'))
    end

    # Controllable env — module_reflection OFF so nothing hits an engine.
    @agent_cfg = {}
    @env_prev  = PWN::Config::Env[:ai]
    # Provider settings live under ai.providers.<engine>; examples fill the slot they need.
    PWN::Config::Env[:ai] = { active: :ollama, module_reflection: false, agent: @agent_cfg, providers: {} }

    # Kill every side-channel that could block / touch the real host.
    allow(PWN::AI::Memory::Index).to receive(:available?).and_return(false) if defined?(PWN::AI::Memory::Index)
    if defined?(PWN::AI::Agent::Extrospection)
      allow(PWN::AI::Agent::Extrospection).to receive(:auto_extrospect).and_return(nil)
      allow(PWN::AI::Agent::Extrospection).to receive(:drift).and_return(changed: [], added: [], removed: [])
    end

    ENV['PWN_CRON_DIR'] = File.join(@tmp, 'cron')
    # Ordinary Loop calls preserve caller-owned episodes. A direct metrics
    # fixture can also start one; it must not become the next example's caller.
    @previous_policy_episode = PWN::AI::Agent::Policy.detach_episode!
    Thread.current[:pwn_pending_pref] = nil
    Thread.current[:pwn_curriculum]   = nil
    Thread.current[:pwn_swarm_depth]  = nil
  end

  after do
    ENV.delete('PWN_CRON_DIR')
    PWN::AI::Agent::Policy.attach_episode!(episode: @previous_policy_episode)
    PWN::Config::Env[:ai] = @env_prev
    Thread.current[:pwn_pending_pref] = nil
    Thread.current[:pwn_curriculum]   = nil
    Thread.current[:pwn_swarm_depth]  = nil
    FileUtils.remove_entry(@tmp) if @tmp && Dir.exist?(@tmp)
  end
end
