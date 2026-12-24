// Fails when the pnpm that runs differs from the `packageManager` field of package.json, so CI and the image
// builds run the pnpm the repository pins (mise.toml; the image's copy is checked against the same sha256).
// pnpm itself does not refuse another version (pnpm-workspace.yaml's `pmOnFail: ignore`, which keeps the lockfile one YAML
// document for GitHub's dependency graph), so this check is what enforces it: every CI job and the image build run it
// before they install (tests/supply_chain/test_pnpm_config.py).
// Usage: node check-pnpm-version.mjs. The project is PROJECT_ROOT (default: the current folder), the folder that holds
// the package.json. PINNED_PNPM_VERSION, when set, is the pnpm that mise.toml pins: packageManager must name it too.
// pnpm is asked with pnpm_config_pm_on_fail=ignore, else it would fetch and run the version packageManager names.
// Exit codes: 0 the versions match; 1 they differ or a file cannot be read; 2 PROJECT_ROOT is no folder.
import { execFileSync } from 'node:child_process';
import { readFileSync, realpathSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const FIELD = /^pnpm@(\d+\.\d+\.\d+)$/;

/**
 * Returns an error message, or null when `actual` is the pnpm named by `packageManager`.
 * @param {string} packageManager The package.json field, for example pnpm@12.22.0.
 * @param {string} actual The output of `pnpm --version`.
 * @returns {string | null}
 */
export function checkPnpmVersion(packageManager, actual) {
  const match = FIELD.exec(String(packageManager));
  if (!match) {
    return `packageManager must be pnpm@<major>.<minor>.<patch>, got ${JSON.stringify(packageManager)}`;
  }
  if (match[1] !== String(actual).trim()) {
    return `pnpm ${String(actual).trim()} is running but packageManager names pnpm@${match[1]}; run scripts/tools.sh install pnpm`;
  }
  return null;
}

// realpath: started through a link, the plain comparison would check nothing and pass.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = process.env.PROJECT_ROOT || '.';
  if (!statSync(root, { throwIfNoEntry: false })?.isDirectory()) {
    console.error(`check-pnpm-version: PROJECT_ROOT is not a folder: ${root}`);
    process.exit(2);
  }
  const { packageManager } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  let actual = '';
  try {
    actual = execFileSync('pnpm', ['--version'], {
      cwd: root,
      encoding: 'utf8',
      env: { ...process.env, pnpm_config_pm_on_fail: 'ignore' },
    });
  } catch {
    actual = '(none on PATH)';
  }
  const pin = process.env.PINNED_PNPM_VERSION;
  const error =
    pin && String(packageManager) !== `pnpm@${pin}`
      ? `packageManager names ${packageManager} but mise.toml pins pnpm ${pin}; they must be the same version`
      : checkPnpmVersion(packageManager, actual);
  if (error) {
    console.error(`check-pnpm-version: ${error}`);
    process.exit(1);
  }
}
