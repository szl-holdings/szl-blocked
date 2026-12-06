# Changelog

## Unreleased

- PyPI publication readiness (owner directive 2026-12-05; lifts the earlier `Private :: Do Not Upload` hold on this package): canonical `pyproject.toml` (setuptools>=77, PEP 639 license, torch-ext package discovery, `[tool.szl.release]` import gate), the canonical `publish-pypi.yml` workflow (szl.pypi-release.v2: Trusted Publishing OIDC, PEP 740 attestations, release-gated; pull_request and push runs build and gate only and never publish) and the canonical `.github/scripts/szl_pypi_release_gate.py` (identical bytes estate-wide). Release path: bump version on main, publish a GitHub Release tagged `v<version>`. Owner-side one-time steps: register the pending publisher for `szl-blocked` on pypi.org (szl-holdings org, workflow publish-pypi.yml, environment pypi) and enable this repository in Zenodo's GitHub integration so the `v0.1.0` release archive mints a DOI.

## 2026-10-13

- One Hub writer: `hf-kernel-publish` (`.github/hf-kernels.json`, `scripts/szl_kernel_publish.py`)
  replaces `hf-mirror.yml` (release mirror and runtime-publication lanes), `hub-joblib-quarantine.yml`
  and their scripts, docs and tests. It builds both noarch variants with `szl_euaiact`, publishes the
  kernel repo `main` and `v1` fast-forward, verifies `get_kernel(version=1)` and `revision="main"`, then
  makes the model repository a pointer card (`build/`, stale scripts and plates pruned; `model.joblib`
  kept absent).
- The committed `build/torch-universal/` copy is removed; the kernel tests now run against the source
  and both generated variants (`tests/conftest.py`). No kernel code changed.

## 2026-08-28

- Quarantine joblib/pickle: forge no longer dumps `model.joblib`; eval refuses the file; Hub deletion is a dispatched PR with exact parent commit.
Honesty README. No kernel math changed.
