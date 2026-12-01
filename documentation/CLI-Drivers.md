# CLI Drivers - `bin/pwn_*`

56 executables (53 `pwn_*` + `pwn`, `pwn-ai`, `pwn-capd`), each a thin `OptionParser`
wrapper over one plugin (or one workflow). They exist so CI/CD can call PWN
without a REPL or an LLM.

![Driver anatomy](diagrams/driver-framework.svg)

## Full list

```text
pwn-ai                             pwn-capd
pwn                                pwn_jenkins_update_plugins
pwn_ai_red_team                    pwn_jenkins_useradd
pwn_android_war_dialer             pwn_mail_agent
pwn_autoinc_version                pwn_msf_postgres_login
pwn_aws_describe_resources         pwn_nessus_cloud_scan_crud
pwn_bdba_groups                    pwn_nessus_cloud_vulnscan
pwn_bdba_scan                      pwn_nexpose
pwn_burp_suite_pro_active_rest_api_scan pwn_nmap_discover_tcp_udp
pwn_burp_suite_pro_active_scan     pwn_openvas_vulnscan
pwn_char_base64_encoding           pwn_pastebin_sample_filter
pwn_char_dec_encoding              pwn_phone
pwn_char_hex_escaped_encoding      pwn_rdoc_to_jsonl
pwn_char_html_entity_encoding      pwn_sast
pwn_char_unicode_escaped_encoding  pwn_serial_check_voicemail
pwn_char_url_encoding              pwn_serial_msr206
pwn_crt_sh                         pwn_serial_qualcomm_commands
pwn_defectdojo_engagement_create   pwn_serial_son_micro_sm132_rfid
pwn_defectdojo_importscan          pwn_setup
pwn_defectdojo_reimportscan        pwn_shodan_graphql_introspection
pwn_diff_csv_files_w_column_exclude pwn_shodan_search
pwn_domain_reversewhois            pwn_simple_http_server
pwn_fuzz_net_app_proto             pwn_web_cache_deception
pwn_gqrx_scanner                   pwn_www_checkip
pwn_jenkins_create_job             pwn_www_uri_buster
pwn_jenkins_create_view            pwn_xss_dom_vectors
pwn_jenkins_install_plugin         pwn_zaproxy_active_rest_api_scan
pwn_jenkins_thinBackup_aws_s3      pwn_zaproxy_active_scan
```

Most drivers support `--help`; inspect source before assuming that convention.
`pwn_msf_postgres_login` is positional (config, hosts, port) and does not have an
OptionParser help path. Never probe it with `--help` against live credentials.

## `pwn_setup` - post-install doctor / provisioner / state migrator

The one driver that isn't a plugin wrapper. It grows a bare `gem install --verbose pwn`
into a fully-armed host by installing OS headers / external tools for whatever
capability profile you ask for, **and** verifies/repairs every persisted
`~/.pwn` state file after an upgrade. Also reachable as `pwn setup` and
`pwn --setup[=PROFILE]`.

```bash
pwn_setup                        # read-only doctor; exit 1 if degraded
pwn_setup --list-profiles
pwn_setup --profile web --yes    # CI-friendly, non-interactive
pwn_setup --deps --dry-run       # print the apt/dnf/pacman/brew/port commands only
pwn_setup --migrate --fix        # ~/.pwn state doctor + autofix (PWN::Config::Migrate)
```

See [Installation](Installation.md) for the full profile table, the
`PWN::Setup` API and the `PWN::Config::Migrate` state-file registry.

## Offline policy evaluation with `pwn-ai`

`pwn-ai --policy evaluate --baseline PATH --candidate PATH` prints two frozen
held-out reports without opening a vault or starting an AI session. The separate
`--policy promote` and `--policy rollback` actions require an explicit target and
both `--approve-policy-change` and `--policy-writers-stopped`. They never start
network tasks or automatically promote on success. See
[Policy-Benchmark](Policy-Benchmark.md#offline-operator-cli) for runnable local
commands, receipt preservation, fresh replay gates, and limitations.

## Typical CI usage

```yaml
# .gitlab-ci.yml
sast:
  image: 0dayinc/pwn:latest
  script:
    - pwn_setup --profile net --yes
    - pwn_setup --check                                   # gate: exit 1 if degraded
    - pwn_sast --help  # use the installed driver's -u/-d/-n contract, not -o
    # Add an explicitly configured authenticated import after verifying artifacts.
```

## Write your own

See [Drivers](Drivers.md) - copy any file in `bin/`, swap the plugin call,
`rake install`, done.

[← Home](Home.md)
