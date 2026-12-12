import { promises as fs } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

// Deny review orchestration and review-only SQL, including stale emitted
// JS, declarations and source maps, at every production packaging boundary.
export function assertReleaseReviewPaths(paths: Iterable<string>): void {
  for (const value of paths) {
    const parts = value.replace(/\\/g, '/').split('/').map(p => p.replace(/[. ]+$/, '').toLowerCase());
    if (parts.some(p => /^recovery-anchored-authority-review(?:\.|$)/.test(p) ||
        /^postgres-lifecycle-witness(?:\.|$)/.test(p) ||
        /^helper-selection-lifecycle-review(?:\.|$)/.test(p) ||
        /^windows-prelogin-native-drain-review(?:\.|$)/.test(p) ||
        /^windows-scheduled-v6-provider-review(?:\.|$)/.test(p) ||
        /^(?:legacy-terminal-cas-review|legacy-terminal-cas-orchestration(?:-review)?|run-legacy-terminal-cas-review)(?:\.|$)/.test(p))) {
      throw Error('RELEASE_REVIEW_OUTPUT_FORBIDDEN: ' + value);
    }
    // The only CMD exception is a dependency-generated npm .bin shim in
    // a Windows payload, never a build command in our distributed sources.
    const npmShim = parts[0] === 'nexowire' && parts[1] === 'app' &&
      parts[2] === 'node_modules' && parts[3] === '.bin' && parts.length === 5 &&
      parts[4] === 'node-which.cmd'; // sole production dependency bin in the accepted lock
    if (parts.some(p => /\.(?:obj|tlog|vcxproj|coff\.txt|disasm\.txt|headers\.txt)$/.test(p) ||
        /^(?:cfg-static-report\.json|cfg-provenance\.json|build-provenance\.json|supervisor-staging-manifest\.json|sha256sums\.txt|cfg-evidence|nx02-unsigned-evidence|nx02-ci-build-evidence)$/.test(p)) ||
        (!npmShim && parts.some(p => /\.cmd$/.test(p))) ||
        parts.some(p => /^(?:job-owner-build|supervisor-build|job-build-[a-f0-9]+)\.cmd$/.test(p))) {
      throw Error('RELEASE_DIAGNOSTIC_OUTPUT_FORBIDDEN: ' + value);
    }
  }
}

async function directoryOrMissing(dir: string): Promise<boolean> {
  try {
    const stat = await fs.lstat(dir);
    if (!stat.isDirectory() || stat.isSymbolicLink()) throw Error('RELEASE_RUNTIME_TREE_UNSAFE: ' + dir);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return false;
    throw error;
  }
}

export async function cleanReleaseRuntime(root: string): Promise<void> {
  const dist = path.join(root, 'dist');
  if (!await directoryOrMissing(dist)) return;
  const runtime = path.join(dist, 'src');
  if (await directoryOrMissing(runtime)) await fs.rm(runtime, {recursive:true, force:true});
}

export async function assertNoReviewOutputs(root: string): Promise<void> {
  const dist = path.join(root, 'dist');
  const runtime = path.join(dist, 'src');
  if (!await directoryOrMissing(dist) || !await directoryOrMissing(runtime)) {
    throw Error('RELEASE_RUNTIME_TREE_MISSING');
  }
  async function walk(dir: string): Promise<void> {
    for (const entry of await fs.readdir(dir, {withFileTypes:true})) {
      const file = path.join(dir, entry.name);
      assertReleaseReviewPaths([path.relative(root, file)]);
      if (entry.isSymbolicLink() || (!entry.isDirectory() && !entry.isFile())) {
        throw Error('RELEASE_RUNTIME_TREE_UNSAFE: ' + file);
      }
      if (entry.isDirectory()) await walk(file);
    }
  }
  await walk(runtime);
  const skills=path.join(root,'skills');
  if(await directoryOrMissing(skills))await walk(skills);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const action = process.argv[2];
  if (action === 'clean') await cleanReleaseRuntime(process.cwd());
  else if (action === 'check') await assertNoReviewOutputs(process.cwd());
  else throw Error('RELEASE_REVIEW_ACTION_INVALID');
}
