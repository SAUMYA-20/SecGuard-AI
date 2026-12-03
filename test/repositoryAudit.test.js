const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const express = require('express');
const { parseGitHubRepositoryUrl, scanLocalRepository } = require('../src/services/repositoryAudit');
const repositoryAuditRouter = require('../src/routes/repositoryAudit');

async function createCheckout() {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'secguard-repo-audit-'));
  const checkout = path.join(root, 'checkout');
  await fs.mkdir(path.join(checkout, '.git'), { recursive: true });
  return { root, checkout };
}

test('scans a local checkout and redacts credential values', async (t) => {
  const { root, checkout } = await createCheckout();
  t.after(() => fs.rm(root, { recursive: true, force: true }));

  const secretValue = 'do-not-return-this-secret-12345';
  await fs.writeFile(path.join(checkout, 'package.json'), JSON.stringify({
    dependencies: { express: '^4.19.0' }
  }));
  await fs.writeFile(path.join(checkout, 'app.js'), `const apiKey = "${secretValue}";\neval(input);\n`);

  const result = await scanLocalRepository({ allowedRoot: root, repoPath: 'checkout' });

  assert.equal(result.summary.filesScanned, 2);
  assert.equal(result.summary.declaredDependencies, 1);
  assert.ok(result.findings.some((finding) => finding.id === 'SECRET_ASSIGNMENT'));
  assert.ok(result.findings.some((finding) => finding.id === 'CODE_DYNAMIC_EVAL'));
  assert.equal(JSON.stringify(result).includes(secretValue), false);
});

test('rejects paths that escape the configured scan root', async (t) => {
  const { root } = await createCheckout();
  t.after(() => fs.rm(root, { recursive: true, force: true }));

  await assert.rejects(
    scanLocalRepository({ allowedRoot: root, repoPath: '../outside' }),
    { code: 'INVALID_REPO_PATH' }
  );
});

test('requires a Git checkout', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'secguard-repo-audit-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));

  await assert.rejects(
    scanLocalRepository({ allowedRoot: root, repoPath: '.' }),
    { code: 'NOT_GIT_CHECKOUT' }
  );
});

test('accepts and canonicalizes a public GitHub repository URL', () => {
  assert.deepEqual(
    parseGitHubRepositoryUrl('https://github.com/example/project.git/'),
    {
      owner: 'example',
      repository: 'project',
      source: 'https://github.com/example/project',
      cloneUrl: 'https://github.com/example/project.git'
    }
  );
});

test('rejects non-GitHub URLs and non-root repository links', () => {
  for (const repositoryUrl of [
    'http://github.com/example/project',
    'https://github.com.example.com/example/project',
    'https://github.com/example/project/tree/main',
    'https://user@github.com/example/project'
  ]) {
    assert.throws(() => parseGitHubRepositoryUrl(repositoryUrl), { code: 'INVALID_REPO_URL' });
  }
});

test('allows anonymous requests and rate limits excess scans', async (t) => {
  const app = express();
  app.use(express.json());
  app.use('/api', repositoryAuditRouter);
  const server = app.listen(0, '127.0.0.1');
  t.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));
  await new Promise((resolve, reject) => {
    server.once('listening', resolve);
    server.once('error', reject);
  });

  const endpoint = `http://127.0.0.1:${server.address().port}/api/repository-audit`;
  for (let requestNumber = 0; requestNumber < 3; requestNumber += 1) {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ repositoryUrl: 'http://example.com/not-github' })
    });
    assert.equal(response.status, 400);
  }

  const rateLimitedResponse = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ repositoryUrl: 'http://example.com/not-github' })
  });
  assert.equal(rateLimitedResponse.status, 429);
});
