# codesign-scan

Decides which Windows PE files (`.node`, `.dll`, `.exe`, found by contents, not extension) in a built Companion module package may be signed with the Bitfocus Authenticode key.

It runs in two places:

- `module-checks.yaml`, in `enforce` mode, so module CI fails before a version is submitted to the developer portal.
- The developer portal's `portal-update-module.yml` in `companion-bundled-modules`, in a job with no secrets. The publish job signs only the files listed in the `approved` output, after checking each file's SHA-256 again.

The action installs its npm dependencies (`sigstore`) from the committed lockfile with `--ignore-scripts`. Dependabot is set to a 7-day cooldown for them. Never run it in a job that holds secrets.

## Policy

A PE file is approved only if all of these hold:

1. **It is not already signed.** A non-empty certificate table means it is left alone. These files are reported, not failed.
2. **It is shipped inside the npm tarball.** The file's origin is worked out from its path:
   - `node_modules/<name>/<path>` maps to `<name>`, at the version in that folder's `package.json`, and must match `package/<path>` in the tarball.
   - `prebuilds/<path>` at the top of the module is matched against every package in `native-packages.json` (written by the build from the build config's `prebuilds` list) at `package/<prebuilds dir>/<path>`.

   The tarball is checked against the registry's `dist.integrity`, and the file must have the same SHA-256. Files created by install scripts are not in the tarball, so they fail.
3. **The version has npm provenance.** The SLSA provenance attestation must verify against the Sigstore public-good trust root, come from GitHub Actions or GitLab CI, and name this exact package, version and tarball hash.
4. **The version is old enough.** By default it must have been published at least 3 days ago. `trusted` entries can change that per package.
5. **The package is within limits.** At most 64 files and 64 MB to sign. Over that, nothing is approved.

`native-packages.json` and every `package.json` in the module are only claims. The tarball hash comparison decides.

Network failures (after 3 attempts with backoff) are reported as infrastructure errors with exit code 2, never as a policy refusal. In `warn` mode they are only a warning.

## Modes

| Mode      | Failing binary          | Network failure |
| --------- | ----------------------- | --------------- |
| `warn`    | warning                 | warning         |
| `sign`    | warning, left unsigned  | job fails       |
| `enforce` | job fails, unless it matches `allowUnsigned` | job fails |

## trusted.json

```json
{
	"minAgeDays": 3,
	"trusted": [{ "package": "@julusian/*", "minAgeDays": 1 }],
	"overrides": [{ "package": "some-package", "versions": ["1.2.3"], "reason": "why" }],
	"allowUnsigned": [
		{ "package": "koffi", "reason": "downloads its binaries in an install script" },
		{ "module": "some-module", "reason": "why" }
	]
}
```

- `package` is an exact name or `@scope/*`. Without `versions`, an entry matches every version.
- `trusted`: a different minimum age for these packages.
- `overrides`: skip the provenance and age rules. The file must still match the tarball.
- `allowUnsigned`: in `enforce` mode, failing files from these packages, or any failing file in these modules, are published unsigned instead of refusing the package.

## Outputs

- `has-files`: `'true'` when at least one file is approved.
- `approved`: `{"files":[{"path","sha256","source"}]}`, paths relative to the module root (the folder holding `companion/manifest.json`).

A summary table is written to the job summary.
