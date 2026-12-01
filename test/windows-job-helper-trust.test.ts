import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { verifyWindowsJobHelperBinary } from '../src/agent/windows-job-owner.js';
import { verifyWindowsKernelJob } from '../src/agent/windows-job-kernel-attestation.js';

test('helper-only replacement is rejected before any executable is launched', {
  skip: process.platform !== 'win32',
}, async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'nx-job-trust-'));
  const helper = path.join(dir, 'windows-job-owner.exe');
  const manifest = path.join(dir, 'windows-job-owner.sha256');
  try {
    // Never execute either synthetic fixture.
    const approvedBytes = Buffer.from('reviewed helper fixture');
    await fs.writeFile(helper, approvedBytes);
    await fs.writeFile(manifest, createHash('sha256').update(approvedBytes).digest('hex'));
    await verifyWindowsJobHelperBinary(helper);
    await fs.writeFile(helper, Buffer.from('replacement with forged NWJOB4 marker'));
    await assert.rejects(
      () => verifyWindowsJobHelperBinary(helper),
      (error: unknown) => error instanceof Error &&
        'code' in error && error.code === 'WINDOWS_JOB_HELPER_UNTRUSTED',
    );
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('forged stdout/marker cannot prove Windows kernel Job ownership', {
  skip: process.platform !== 'win32',
  timeout: 15_000,
}, async () => {
  // Current test-runner PID, fake FILETIME and unallocated unique Job name.
  // This MUST fail even if a substituted helper emitted valid NWJOB4 syntax.
  // No process is spawned or terminated in this negative test.
  await assert.rejects(
    () => verifyWindowsKernelJob(process.pid, '133000000000000000', process.pid, '99999'),
    /WINDOWS_JOB_KERNEL_ATTESTATION_FAILED/,
  );
});

test('helper path must not point through a symbolic link', {
  skip: process.platform !== 'win32',
}, async (t) => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'nx-job-link-'));
  try {
    const target = path.join(dir, 'target.exe');
    const helper = path.join(dir, 'windows-job-owner.exe');
    const bytes = Buffer.from('synthetic');
    await fs.writeFile(target, bytes);
    await fs.writeFile(path.join(dir, 'windows-job-owner.sha256'),
      createHash('sha256').update(bytes).digest('hex'));
    try {
      await fs.symlink(target, helper, 'file');
    } catch (error) {
      if (typeof error === 'object' && error && 'code' in error &&
          ['EPERM', 'EACCES'].includes(String(error.code))) {
        t.skip('Windows test account cannot create symbolic links');
        return;
      }
      throw error;
    }
    await assert.rejects(() => verifyWindowsJobHelperBinary(helper),
      (error: unknown) => error instanceof Error && 'code' in error &&
        error.code === 'WINDOWS_JOB_HELPER_UNTRUSTED');
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('tagged production bundle fails closed without pinned Authenticode publisher', {
  skip: process.platform !== 'win32',
  timeout: 45_000,
}, async () => {
  const fixtureRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'nx-job-release-block-'));
  try {
    // Exercise the actual builder in an isolated cwd, not the checkout's dist.
    // No executable, certificate, signing tool or signature is fabricated.
    const builder = path.resolve('scripts/build-windows-user-bundle.ts');
    const loader = import.meta.resolve('tsx');
    const outputDir = path.join(fixtureRoot, 'output');
    const sentinel = path.join(outputDir, 'untouched.txt');
    await fs.mkdir(outputDir);
    await fs.writeFile(sentinel, 'existing output must survive every denial');
    await fs.copyFile(path.resolve('package.json'), path.join(fixtureRoot, 'package.json'));
    const env: NodeJS.ProcessEnv = { ...process.env, GITHUB_REF_TYPE: 'tag' };
    delete env.NEXOWIRE_WINDOWS_JOB_PUBLISHER_THUMBPRINT;
    const deny = async (expected: RegExp) => {
      const attempted = spawnSync(process.execPath,
        ['--import', loader, builder,
          '--output-dir', outputDir,
          '--source-sha', '0000000000000000000000000000000000000000'],
        { cwd: fixtureRoot, env, windowsHide: true, encoding: 'utf8',
          timeout: 12_000, maxBuffer: 16_384 });
      assert.ifError(attempted.error);
      assert.equal(attempted.signal, null);
      assert.equal(attempted.status, 1, attempted.stderr);
      assert.match((attempted.stderr ?? '') + (attempted.stdout ?? ''), expected);
      assert.deepEqual(await fs.readdir(outputDir), ['untouched.txt']);
      assert.equal(await fs.readFile(sentinel, 'utf8'), 'existing output must survive every denial');
    };
    // First prove the missing-runtime packaging boundary independently.
    await deny(/RELEASE_RUNTIME_TREE_MISSING/);
    const runtime = path.join(fixtureRoot, 'dist', 'src');
    await fs.mkdir(runtime, { recursive: true });
    const forbidden = path.join(runtime, 'legacy-terminal-cas-review.sql');
    await fs.writeFile(forbidden, 'review-only fixture; never execute');
    await deny(/RELEASE_REVIEW_OUTPUT_FORBIDDEN: .*legacy-terminal-cas-review\.sql/);
    await fs.unlink(forbidden);
    // The clean tree is enough to reach the publisher configuration gate.
    // The missing pin must fail before reading any helper or running signing tools.
    await deny(/WINDOWS_JOB_TRUSTED_PUBLISHER_NOT_CONFIGURED/);
    await assert.rejects(fs.access(path.join(fixtureRoot, 'native')), { code: 'ENOENT' });
  } finally {
    await fs.rm(fixtureRoot, { recursive: true, force: true });
  }
});
