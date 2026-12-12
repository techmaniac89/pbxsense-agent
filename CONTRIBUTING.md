# Contributing to PBXSense Agent

Start with [support](SUPPORT.md) for bug reports. Discuss significant changes
with the maintainer before starting work. This repository has no published
license file. Confirm contribution and reuse terms with the maintainer.

## Prepare a change

- Follow [local setup](docs/DEVELOPMENT.md#local-setup) and use synthetic data.
- Keep vendor-specific parsing in the [connector](docs/CONNECTORS.md#add-a-connector).
- Document configuration, compatibility and migration changes. Add a regression test for behavior changes.
- Keep local environment files, private PBX exports, vendor packages and generated release archives out of commits.

## Verify

From an activated development environment at the repository root, run

```bash
python scripts/check_contract.py
python -m unittest discover -s tests
git diff --check
```

Include the commands and results in your pull request. Call out any checks
requiring real hardware. See [release packaging](docs/DEVELOPMENT.md#release-artifacts)
for version and installer conventions. Follow the [security policy](docs/SECURITY.md#report-a-vulnerability)
for sensitive reports.
