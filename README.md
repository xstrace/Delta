# Delta

> Clean workspace on `main`, ready for the new architecture.

## Previous Work Archive

All v1 artifacts (45 zero-regex Sigma rules across Linux & Network, research playbooks/catalogs, and the Elastic → Unified IR → Splunk SPL / Sigma transpiler MVP) are permanently archived and pushed to GitHub:

- **Branch**: `archive/v1-sigma-transpiler`
- **Tag**: `v1-archive`

To inspect or restore v1 at any time:

```bash
git checkout archive/v1-sigma-transpiler
# Optional: restore the Elastic detection-rules submodule
git submodule update --init --depth 1
```
