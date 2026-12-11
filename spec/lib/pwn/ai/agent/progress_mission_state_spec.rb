# frozen_string_literal: true

require 'spec_helper'

# The ledger as mission state beyond URLs: hosts reached over a remote
# shell, files deployed onto them, processes started or stopped, the
# model's own strategy/milestones/facts/blockers through progress_note,
# environment facts the host promotes from repeated failures, a review
# notice when nothing moves, a handoff when the run dies, and a persisted
# ledger the next "continue" resumes from. Hosts and paths here are
# placeholders.
RSpec.describe PWN::AI::Agent::Progress, 'mission state' do
  include_context 'pwn tmp sandbox'

  let(:request) { 'SSH as ops to host `node-a` with key-based auth, start the agent on it and keep it running until it finishes' }
  let(:ok) { ->(out = '') { JSON.generate(success: true, result: { stdout: out, stderr: '', exit_code: 0 }) } }
  let(:failed) { ->(err) { JSON.generate(success: false, result: { stdout: '', stderr: err, exit_code: 1 }) } }

  before { described_class.begin!(request: request, session_id: 'sess-1') }
  after { described_class.reset! }

  def shell(command, result)
    described_class.note!(name: 'shell', args: { command: command }, result: result)
  end

  it 'reads a login and a backticked host name from the request as targets' do
    expect(described_class.current[:targets]).to eq(['node-a'])
    described_class.reset!
    described_class.begin!(request: 'mail alice@lab.test the report, then log in as ops@pi4.local and read /var/log/syslog')
    expect(described_class.current[:targets]).to eq(['pi4.local'])
  end

  it 'records remote hosts, deployments and process control from shell dispatches, local or over the remote shell' do
    shell('ssh -i /opt/keys/id -o BatchMode=yes -o ConnectTimeout=8 ops@node-a "uname -a"', ok.call('Linux node-a'))
    shell('scp -i /opt/keys/id /opt/work/agent.py ops@node-a:/opt/app/agent.py', ok.call)
    shell('scp -i /opt/keys/id ops@node-a:/tmp/frame.raw /opt/work/frame.raw', ok.call)
    shell('ssh ops@node-a "sudo pkill -f supervisor; nohup python3 /opt/app/agent.py > /tmp/agent.log 2>&1 &"', ok.call)
    shell('SSH="ssh -i /opt/keys/id ops@node-a"; $SSH "systemctl --user restart agent"', ok.call)
    shell('ssh ops@node-b true', failed.call('ssh: connect to host node-b port 22: No route to host'))
    shell('nohup ./local_watcher.sh > /opt/work/w.log 2>&1 &', ok.call)
    ledger = described_class.current
    expect(ledger[:remote_hosts].keys).to eq(['node-a'])
    expect(ledger[:remote_hosts]['node-a'][:tools]).to eq('ssh' => 3, 'scp' => 2)
    expect(ledger[:hosts]).to include('node-a')
    expect(ledger[:deployed]['node-a'].to_a).to eq(['/opt/app/agent.py'])
    expect(ledger[:processes]).to include(
      { host: 'node-a', verb: 'pkill', target: 'supervisor', sudo: true },
      { host: 'node-a', verb: 'started', target: 'python3 agent.py', sudo: false },
      { host: 'node-a', verb: 'systemctl restart', target: 'agent', sudo: false },
      { host: 'local', verb: 'started', target: 'local_watcher.sh', sudo: false }
    )
    block = described_class.block
    expect(block).to include('- remote hosts reached: node-a (ssh×3 scp×2)')
    expect(block).to include('- deployed on remote hosts (most recent first): node-a:/opt/app/agent.py')
    expect(block).to include('[pkill supervisor on node-a (sudo)]', '[started python3 agent.py on node-a]', '[started local_watcher.sh]')
    expect(block.index('[pkill supervisor')).to be < block.index('[started python3')
  end

  it 'promotes a failure line met twice into an environment fact the block carries' do
    shell('mkdir -p /srv/out', failed.call("mkdir: cannot create directory '/srv/out': Permission denied"))
    expect(described_class.block).not_to include('environment:')
    shell('mkdir -p /srv/out', failed.call("mkdir: cannot create directory '/srv/out': Permission denied"))
    expect(described_class.block).to include("- environment: repeated error ×2: mkdir: cannot create directory '/srv/out': Permission denied — change the approach, not the retry")
    described_class.note_environment!(facts: ['shell is /bin/sh (POSIX sh: no bashisms)'])
    expect(described_class.block).to include('shell is /bin/sh (POSIX sh: no bashisms)')
  end

  it 'keeps the strategy, milestones, facts and blockers the model writes, and marks a milestone without ledger evidence as a claim' do
    shell('scp /opt/work/agent.py ops@node-a:/opt/app/agent.py', ok.call)
    described_class.note_meaning!(op: 'strategy', text: 'Run the agent over ssh and verify it with a process list')
    described_class.note_meaning!(op: 'milestone', text: 'agent deployed', evidence: '/opt/app/agent.py')
    described_class.note_meaning!(op: 'milestone', text: 'level cleared', evidence: 'the screen')
    described_class.note_meaning!(op: 'fact', text: 'the agent needs DISPLAY=:0')
    described_class.note_meaning!(op: 'blocker', text: 'no framebuffer access')
    expect(described_class.block).to include(
      '- strategy (set at call 1): Run the agent over ssh and verify it with a process list',
      '- blockers: no framebuffer access',
      '- milestones: agent deployed · level cleared (claimed, no evidence on this ledger)',
      '- facts: the agent needs DISPLAY=:0'
    )
    described_class.note_meaning!(op: 'blocker', text: 'no framebuffer access', resolved: true)
    expect(described_class.block).not_to include('blockers:')
    expect { described_class.note_meaning!(op: 'wish', text: 'x') }.to raise_error(ArgumentError, /strategy, milestone, fact or blocker/)
    expect { described_class.note_meaning!(op: 'fact', text: ' ') }.to raise_error(ArgumentError, /text is required/)
  end

  it 'hints at progress_note once a run has worked without any meaning on record' do
    expect(described_class.block).to be_nil
    shell("ssh ops@node-a 'echo 0'", ok.call('0'))
    expect(described_class.block).not_to include('progress_note')
    described_class::MEANING_HINT_AFTER.times { |i| shell("ssh ops@node-a 'echo #{i}'", ok.call(i.to_s)) }
    expect(described_class.block).to include("no strategy or milestone on record: progress_note(op: 'strategy'|'milestone'|'fact'|'blocker', text:)")
  end

  it 'asks for the strategy once progress has stalled for REVIEW_AFTER_CALLS tool calls, and a progress_note ends the stall' do
    messages = [{ role: 'system', content: 'fixture' }, { role: 'user', content: request }]
    shell('ssh ops@node-a uptime', ok.call('up'))
    expect(described_class.review_notice!(messages: messages)).to be_nil
    (described_class::REVIEW_AFTER_CALLS - 1).times { shell('ssh ops@node-a uptime', ok.call('up')) }
    expect(described_class.review_notice!(messages: messages)).to be_nil
    shell('ssh ops@node-a uptime', ok.call('up'))
    notice = described_class.review_notice!(messages: messages)
    expect(notice).to start_with(described_class::REVIEW_MARK)
    expect(notice).to include("#{described_class::REVIEW_AFTER_CALLS} tool calls since the last milestone", 'No strategy is on record', "progress_note(op: 'strategy'")
    expect(messages.last).to eq(role: 'user', content: notice)
    expect(described_class.review_notice!(messages: messages)).to be_nil
    described_class.note_meaning!(op: 'strategy', text: 'poll the agent log instead of the screen')
    (described_class::REVIEW_AFTER_CALLS - 1).times { shell('ssh ops@node-a uptime', ok.call('up')) }
    expect(described_class.review_notice!(messages: messages)).to be_nil
    shell('scp /opt/work/patch.py ops@node-a:/opt/app/patch.py', ok.call)
    expect(described_class.review_notice!(messages: messages)).to be_nil
    shell('ssh ops@node-a uptime', ok.call('up'))
    expect(described_class.review_notice!(messages: messages)).to be_nil
  end

  it 'persists the ledger after every call and writes a handoff a continued request resumes from' do
    shell('scp /opt/work/agent.py ops@node-a:/opt/app/agent.py', ok.call)
    shell('ssh ops@node-a "nohup python3 /opt/app/agent.py &"', ok.call)
    described_class.note_meaning!(op: 'strategy', text: 'drive the agent over ssh')
    described_class.note_meaning!(op: 'fact', text: 'the agent logs to /tmp/agent.log')
    path = File.join(described_class::MISSIONS_DIR, 'sess-1.json')
    expect(File).to exist(path)
    saved = JSON.parse(File.read(path), symbolize_names: true)
    expect(saved[:deployed]).to eq('node-a': ['/opt/app/agent.py'])
    expect(saved[:meaning][:strategy][:text]).to eq('drive the agent over ssh')

    handoff = described_class.handoff(error: RuntimeError.new('provider went away'))
    expect(handoff).to start_with("#{described_class::HANDOFF_MARK}: this request ended without a final answer (RuntimeError: provider went away).")
    expect(handoff).to include(
      "request: #{request}",
      'work done: 2 tool calls (0 failed)',
      'remote host node-a: scp×1 ssh×1',
      'deployed on node-a: /opt/app/agent.py',
      'processes started (may still be running): python3 agent.py on node-a',
      'strategy: drive the agent over ssh',
      'facts: the agent logs to /tmp/agent.log',
      "resume: say \"continue\" in this session; the ledger is at #{path}"
    )

    described_class.reset!
    described_class.begin!(request: 'continue', session_id: 'sess-1')
    expect(described_class.current[:meaning][:strategy]).to be_nil
    described_class.resume_from!(session_id: 'sess-1')
    expect(described_class.current[:meaning][:strategy][:text]).to eq('drive the agent over ssh')
    expect(described_class.current[:meaning][:facts]).to eq(['the agent logs to /tmp/agent.log'])
    expect(described_class.current[:tools]).to be_empty
    expect(described_class.resume_from!(session_id: 'never-ran')).to be_nil
  end
end
