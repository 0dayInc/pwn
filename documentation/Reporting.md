# `PWN::Reports` - Findings Pipeline

![Reporting pipeline](diagrams/reporting-pipeline.svg)

> **Install:** `pwn setup --profile vision` - imagemagick · graphviz ·
> rmagick / gruff headers. See [Installation](Installation.md).

## Generators  (`lib/pwn/reports/*.rb`)

| Module | Consumes | Emits |
|---|---|---|
| `Reports::Format::PDF` / `HTML` / `Markdown` / `XML` / `CSV` / `JSON` / `SARIF` | findings Hash | `.pdf` / `.html` / `.md` / `.xml` / `.csv` / `.json` / `.sarif` |
| `Reports::SAST` | `PWN::SAST::Factory` output | HTML via `Format::HTMLHeader` / `Format::HTMLFooter`, plus JSON |
| `Reports::Fuzz` | `PWN::Fuzz::Fuzz` crash log | HTML + JSON |
| `Reports::URIBuster` | `pwn_www_uri_buster` output | HTML |
| `Reports::Phone` | `PWN::Comms::BareSIP` recon | HTML |
| `Reports::AIRedTeam` | red-team rows | report writer, not a serializer |
| `Reports::Engagement` | `PWN::Triage::Findings.report` rows for one engagement (or an explicit `findings:` Array) | `render` writes one `.md` / `.html` / `.json` / `.pdf` file; `generate` writes md + html + json side by side |

## Delivery integrations

| Plugin | Purpose |
|---|---|
| `PWN::Triage::DefectDojo` | `importscan` / `reimportscan` / `engagement_create` (also `bin/pwn_defectdojo_*`) |
| `PWN::Triage::JiraDataCenter` | Create issues from findings |
| `PWN::Comms::SlackClient` / `MailAgent` | Notify |

## Severity and chain gates

`Findings.record` and `record_structured` store `severity: info` and `verification_status: not_executed`. `verify` runs the stored PoC and searches that transcript. The claimed severity is published only when the status is `reproduced`.

`PWN::Reports.report_payload` calls `refuse_unproven_combined!` before a chain leaves the process. It refuses to print `high` or `critical` for a linked pair that is not `reproduced`, or whose combined-impact file does not name every id. Max-of-two is not a chain.

Nuclei and SBOM leads stay recon observations until a later `verify` reproduces them.

## Engagement report deliverable

`PWN::Reports::Engagement.render` writes one client-facing report file and returns what was written:

```ruby
PWN::Reports::Engagement.render(
  format: 'pdf',                                    # md | html | json | pdf (inferred from the path extension when omitted)
  path: '/tmp/webapp_pentest/pentest-report.pdf', # absolute; parent directories are created; written exactly here
  engagement: 'webapp'                              # defaults to 'default' (rows recorded without an engagement_id)
)
# => { path: '/tmp/webapp_pentest/pentest-report.pdf', format: 'pdf', bytes: 8421, sha256: '…' }
```

Without `path:`, `dir_path:` + `report_name:` name the file (defaults: `~/.pwn/exports/engagement-<engagement>.<ext>`). A relative or empty `path:`, a path whose extension disagrees with `format:`, or an unknown format raises `ArgumentError` before anything is written. PDF output comes from `Reports::Format::PDF` (a minimal PDF 1.4 writer, no wkhtmltopdf). Every format goes through `PWN::Reports.report_payload`, so the unverified-linked-pair refusal above applies to the PDF too.

The pwn-ai tool `finding_report` exposes the same contract to the model: `finding_report()` lists the recorded rows, while `finding_report(format: 'pdf', path: '/abs/report.pdf')` (or `dir_path:`/`report_name:`, plus `engagement:`) writes the report and returns `path`, `format`, `bytes`, `sha256`, and `findings` (the number of rows included). The returned digest lets the mission verify the deliverable it precommitted. Without `engagement:` the active engagement is reported on; when that engagement has no rows but the store holds findings under another one, the tool answers `{"success":false,"code":"REPORT_EMPTY","findings_by_engagement":{"webapp-pentest":8},"next":"call finding_report again with engagement: 'webapp-pentest' …"}` and writes nothing, so an empty render never replaces a finished deliverable.

## Example

```ruby
require 'fileutils'
rows = PWN::SAST::Factory.scan(dir_path: './src')
FileUtils.mkdir_p('./out')
PWN::Reports::SAST.generate(
  dir_path: './out', results_hash: { data: rows }, report_name: 'report'
)
# Importing is a separate authenticated operation; use DefectDojo.help and
# pwn_defectdojo_importscan --help for the installed integration's contract.
```

[← Home](Home.md) · [SAST](SAST.md) · [Fuzzing](Fuzzing.md)
