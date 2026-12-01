---
name: pwn-scm-github
description: Drive PWN::SCM::Github from pwn_eval.
license: MIT
allowed-tools: [pwn, pwn_eval]
metadata:
  bundled: true
  generated: true
  module: PWN::SCM::Github
  source: pwn/scm/github.rb
---

# PWN::SCM::Github

This plugin is used for interacting w/ Github's REST API using the 'rest' browser type of PWN::HTTP::TransparentBrowser. Credentials are sourced from PWN::Config::Env.dig(:scm, :github): plugins: github: username: your-gh-login personal_access_token: [set in pwn-vault] A PAT with `repo` + `workflow` scopes is sufficient for every method here AND for the `gh` CLI (exported as GH_TOKEN by [redacted].gh).

## When to use

Call `PWN::SCM::Github` from `pwn_eval` when the task needs this module.
Do not reimplement it in shell.

## Methodologies

Generated from `pwn/scm/github.rb`. Prefer the public class methods below.
Class methods take `(opts = {})` and read `opts`.

## How to call

```ruby
PWN::SCM::Github.help
PWN::SCM::Github.download_all_gists(opts)
```

## Public methods

- `download_all_gists`
- `workflow_runs`
- `workflow_run_jobs`
- `job_log`
- `open_fix_pr`
- `api`
- `gh`
- `open`
- `login`
- `logout`
- `close`
- `authors`
- `help`

## References

- `references/urls.md` — URLs from source

## Source

`pwn/scm/github.rb`

## Verification

`PWN::SCM::Github.respond_to?(:download_all_gists)` after the
module is loaded. Read the source for parameter names.
