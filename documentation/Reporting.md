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
| `Reports::AIRedTeam` / `Reports::Engagement` | red-team and engagement rows | report writers, not serializers |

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
