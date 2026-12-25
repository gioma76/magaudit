# MagAudit

Finds leaked keys, unsafe code and suspicious dependencies in the lines you are about to
merge. Free, with no account and no AI model involved. **You may use it, but not sell it**: see
[License](#license).

**This project is no longer maintained.** It is published as is: use it, copy it or fork it.
Code comments and some command-line messages are in Spanish.

## What it finds

| | Local command | GitHub Action |
|---|---|---|
| Leaked keys (AWS, GitHub, Stripe, private keys...) | yes | no |
| Unsafe code (`eval`, SQL by interpolation, TLS disabled...) | yes | no |
| Unsafe Dockerfiles, GitHub workflows, Terraform and Kubernetes files | yes | no |
| Dependencies with a published vulnerability (exact versions only) | yes | no |
| Dependencies that do not exist, or were published days ago with few users | no | yes |

## On your computer

You need Python 3.11 or later, and git.

```bash
git clone https://github.com/gioma76/magaudit.git
pip install -r magaudit/requirements.txt

cd your-project
python ../magaudit/tools/magaudit.py                 # uncommitted changes
python ../magaudit/tools/magaudit.py --staged        # what is about to be committed
python ../magaudit/tools/magaudit.py --contra main   # everything your branch adds
python ../magaudit/tools/magaudit.py --sin-red       # fully offline
```

Exit code: `0` clean, `1` serious findings, `2` minor findings, `3` git failed.

Your code never leaves your machine. The vulnerability lookup sends only package names and
versions to GitHub's public advisory database; `--sin-red` turns it off.

## In your pull requests

```yaml
name: Dependency check
on: pull_request

permissions:
  contents: read

jobs:
  deps:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: gioma76/magaudit@v1
```

`fail-on` accepts `high` (default), `critical` or `none`. Only package names leave the runner,
to PyPI, npm and their download counters (`pypistats.org`, `api.npmjs.org`).

## Limits

- It reads added lines only, with fixed rules. It misses things and it can be wrong. A clean
  result does not mean the code is safe.
- It does not read lockfiles or inspect what a package does.
- Rules and advisories were last reviewed in November 2026.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## License

[MIT with the Commons Clause](LICENSE). In short (the license text is what counts):

| You may | You may not |
|---|---|
| Use it for free, also inside a company | Sell it, or sell a copy you changed |
| Copy, change and share it, keeping the license | Charge for hosting, support or a service whose value comes mainly from it |

The source is public, but because of that restriction this is not "open source" in the strict
sense.

## Credits

Two GitHub Actions rules come from
[Cloudflare's security-audit skill](https://github.com/cloudflare/security-audit-skill) (MIT, see [notices](THIRD_PARTY_NOTICES.md)).
