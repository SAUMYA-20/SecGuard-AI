const fs = require('fs').promises;
const { spawn } = require('child_process');
const os = require('os');
const path = require('path');

const MAX_FILES = 4000;
const MAX_FILE_BYTES = 512 * 1024;
const MAX_TOTAL_BYTES = 20 * 1024 * 1024;
const MAX_FINDINGS = 250;
const GIT_CLONE_TIMEOUT_MS = 90 * 1000;

const IGNORED_DIRECTORIES = new Set([
  '.git', '.next', '.nuxt', '.turbo', 'coverage', 'dist', 'build',
  'node_modules', 'vendor', 'target', 'out', 'bin', 'obj'
]);

const TEXT_EXTENSIONS = new Set([
  '.c', '.cc', '.cfg', '.conf', '.cpp', '.cs', '.css', '.dockerfile',
  '.go', '.h', '.hpp', '.htm', '.html', '.ini', '.java', '.js', '.json',
  '.jsx', '.kt', '.mjs', '.php', '.properties', '.ps1', '.py', '.rb',
  '.rs', '.sh', '.sql', '.swift', '.toml', '.ts', '.tsx', '.xml', '.yaml',
  '.yml'
]);

const RULES = [
  {
    id: 'SECRET_PRIVATE_KEY',
    title: 'Private key material in source',
    severity: 'critical',
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/,
    description: 'A private key block appears in a tracked file.',
    remediation: 'Remove the key from source control, rotate it, and load it from a secret manager.'
  },
  {
    id: 'SECRET_TOKEN_FORMAT',
    title: 'Credential token pattern in source',
    severity: 'high',
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})\b/,
    description: 'A value resembles a credential token.',
    remediation: 'Revoke and rotate the credential, then load secrets from the runtime environment.'
  },
  {
    id: 'CODE_DYNAMIC_EVAL',
    title: 'Dynamic code execution',
    severity: 'medium',
    pattern: /\beval\s*\(|\bnew\s+Function\s*\(/,
    description: 'Dynamic code execution can turn untrusted input into executable code.',
    remediation: 'Avoid evaluating strings as code; use explicit parsing and fixed operations.'
  },
  {
    id: 'WEB_UNSAFE_HTML',
    title: 'Direct HTML insertion',
    severity: 'medium',
    pattern: /\.innerHTML\s*=/,
    description: 'Direct HTML insertion needs review when the value can contain untrusted data.',
    remediation: 'Prefer textContent or sanitize untrusted markup with a maintained sanitizer.'
  }
];

function createScanError(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function parseGitHubRepositoryUrl(repositoryUrl) {
  if (typeof repositoryUrl !== 'string' || repositoryUrl.length > 2048) {
    throw createScanError('INVALID_REPO_URL', 'Enter a valid public GitHub repository URL.');
  }

  let url;
  try {
    url = new URL(repositoryUrl);
  } catch (error) {
    throw createScanError('INVALID_REPO_URL', 'Enter a valid public GitHub repository URL.');
  }

  if (url.protocol !== 'https:' || url.hostname !== 'github.com' || url.port || url.username || url.password) {
    throw createScanError('INVALID_REPO_URL', 'Only HTTPS URLs hosted on github.com are supported.');
  }

  let segments;
  try {
    segments = url.pathname.split('/').filter(Boolean).map((segment) => decodeURIComponent(segment));
  } catch (error) {
    throw createScanError('INVALID_REPO_URL', 'The GitHub repository URL contains an invalid path.');
  }

  if (segments.length !== 2) {
    throw createScanError('INVALID_REPO_URL', 'Enter the repository root URL, such as https://github.com/owner/repository.');
  }

  const [owner, rawRepository] = segments;
  const repository = rawRepository.endsWith('.git')
    ? rawRepository.slice(0, -4)
    : rawRepository;
  if (!/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(owner)
    || !/^[A-Za-z0-9_.-]+$/.test(repository)
    || repository === '.'
    || repository === '..') {
    throw createScanError('INVALID_REPO_URL', 'The GitHub repository URL contains an invalid owner or repository name.');
  }

  return {
    owner,
    repository,
    source: `https://github.com/${owner}/${repository}`,
    cloneUrl: `https://github.com/${owner}/${repository}.git`
  };
}

function clonePublicRepository(cloneUrl, checkoutPath, isolatedGitConfig) {
  return new Promise((resolve, reject) => {
    const child = spawn('git', [
      'clone',
      '--depth=1',
      '--single-branch',
      '--no-tags',
      '--no-recurse-submodules',
      '--',
      cloneUrl,
      checkoutPath
    ], {
      windowsHide: true,
      stdio: 'ignore',
      env: {
        ...process.env,
        GIT_CONFIG_GLOBAL: isolatedGitConfig,
        GIT_CONFIG_NOSYSTEM: '1',
        GIT_LFS_SKIP_SMUDGE: '1',
        GIT_TERMINAL_PROMPT: '0'
      }
    });

    let timedOut = false;
    const timeout = setTimeout(() => {
      timedOut = true;
      child.kill();
    }, GIT_CLONE_TIMEOUT_MS);

    child.once('error', (error) => {
      clearTimeout(timeout);
      if (error.code === 'ENOENT') {
        reject(createScanError('GIT_NOT_AVAILABLE', 'Git must be installed and available on the server PATH.'));
      } else {
        reject(createScanError('GITHUB_CLONE_FAILED', 'Could not retrieve the public GitHub repository.'));
      }
    });

    child.once('close', (code) => {
      clearTimeout(timeout);
      if (timedOut) {
        reject(createScanError('GITHUB_CLONE_TIMEOUT', 'The GitHub repository download exceeded the time limit.'));
      } else if (code !== 0) {
        reject(createScanError('GITHUB_CLONE_FAILED', 'Could not retrieve the public repository. Check that the URL is correct and the repository is public.'));
      } else {
        resolve();
      }
    });
  });
}

function isWithinDirectory(root, candidate) {
  const relative = path.relative(root, candidate);
  return relative === '' || (!path.isAbsolute(relative) && relative !== '..' && !relative.startsWith(`..${path.sep}`));
}

function isScannableFile(fileName) {
  const lowerName = fileName.toLowerCase();
  return lowerName === '.env'
    || lowerName.startsWith('.env.')
    || lowerName === 'dockerfile'
    || TEXT_EXTENSIONS.has(path.extname(lowerName));
}

function isPlaceholder(value) {
  return /^(?:your|example|sample|placeholder|change[-_ ]?me|changeme|redacted|dummy|test|xxx|process\.env|env\.)/i.test(value.trim());
}

function getCredentialAssignment(line) {
  const match = line.match(/\b(?:api[_-]?key|access[_-]?key|client[_-]?secret|password|passwd|secret|token)\b\s*[:=]\s*(['"`])([^'"`]{8,})\1/i);
  if (!match || isPlaceholder(match[2])) return null;
  return match[2];
}

function addFinding(findings, finding) {
  if (findings.length >= MAX_FINDINGS) return;
  if (findings.some((item) => item.id === finding.id && item.file === finding.file)) return;
  findings.push(finding);
}

function inspectText(content, relativeFile, findings) {
  const lines = content.split(/\r?\n/);
  for (let index = 0; index < lines.length && findings.length < MAX_FINDINGS; index += 1) {
    const line = lines[index];
    for (const rule of RULES) {
      if (!rule.pattern.test(line)) continue;
      addFinding(findings, {
        id: rule.id,
        title: rule.title,
        severity: rule.severity,
        file: relativeFile,
        line: index + 1,
        description: rule.description,
        remediation: rule.remediation
      });
    }

    if (getCredentialAssignment(line)) {
      addFinding(findings, {
        id: 'SECRET_ASSIGNMENT',
        title: 'Possible hard-coded credential',
        severity: 'high',
        file: relativeFile,
        line: index + 1,
        description: 'A credential-like setting has a literal value in source.',
        remediation: 'Verify the value is not a real credential; use environment variables or a secret manager.'
      });
    }
  }
}

function countPackageDependencies(content, relativeFile, findings) {
  try {
    const manifest = JSON.parse(content);
    return ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']
      .reduce((count, group) => {
        const dependencies = manifest[group];
        return count + (dependencies && typeof dependencies === 'object' ? Object.keys(dependencies).length : 0);
      }, 0);
  } catch (error) {
    addFinding(findings, {
      id: 'MANIFEST_INVALID_JSON',
      title: 'Invalid package manifest',
      severity: 'low',
      file: relativeFile,
      line: 1,
      description: 'package.json could not be parsed.',
      remediation: 'Correct the JSON syntax so dependency metadata can be reviewed.'
    });
    return 0;
  }
}

async function scanLocalRepository(options) {
  const allowedRoot = path.resolve(options.allowedRoot || process.cwd());
  if (options.repoPath !== undefined && typeof options.repoPath !== 'string') {
    throw createScanError('INVALID_REPO_PATH', 'Repository path must be a relative path string.');
  }
  const requestedPath = typeof options.repoPath === 'string' && options.repoPath.trim()
    ? options.repoPath.trim()
    : '.';

  if (path.isAbsolute(requestedPath) || requestedPath.includes('\0')) {
    throw createScanError('INVALID_REPO_PATH', 'Enter a path relative to the configured repository scan root.');
  }

  const segments = requestedPath.replace(/\\/g, '/').split('/');
  if (segments.includes('..')) {
    throw createScanError('INVALID_REPO_PATH', 'Repository paths cannot traverse outside the configured scan root.');
  }

  let realRoot;
  try {
    realRoot = await fs.realpath(allowedRoot);
  } catch (error) {
    throw createScanError('REPO_ROOT_UNAVAILABLE', 'The configured repository scan root does not exist on the server.');
  }

  const candidate = path.resolve(realRoot, requestedPath);
  if (!isWithinDirectory(realRoot, candidate)) {
    throw createScanError('INVALID_REPO_PATH', 'Repository paths must stay inside the configured scan root.');
  }

  let repositoryPath;
  try {
    repositoryPath = await fs.realpath(candidate);
  } catch (error) {
    throw createScanError('REPO_NOT_FOUND', 'The requested local checkout was not found under the configured scan root.');
  }

  if (!isWithinDirectory(realRoot, repositoryPath)) {
    throw createScanError('INVALID_REPO_PATH', 'The requested checkout resolves outside the configured scan root.');
  }

  const repositoryStat = await fs.stat(repositoryPath);
  if (!repositoryStat.isDirectory()) {
    throw createScanError('REPO_NOT_DIRECTORY', 'The requested checkout path must be a directory.');
  }

  try {
    await fs.lstat(path.join(repositoryPath, '.git'));
  } catch (error) {
    throw createScanError('NOT_GIT_CHECKOUT', 'The requested directory is not a Git checkout.');
  }

  const state = {
    scannedFiles: 0,
    bytesRead: 0,
    packageManifests: 0,
    declaredDependencies: 0,
    skippedLargeFiles: 0,
    skippedBinaryFiles: 0,
    truncated: false,
    findings: []
  };

  async function visit(directory, relativeDirectory) {
    if (state.scannedFiles >= MAX_FILES || state.bytesRead >= MAX_TOTAL_BYTES || state.findings.length >= MAX_FINDINGS) {
      state.truncated = true;
      return;
    }

    const entries = await fs.readdir(directory, { withFileTypes: true });
    entries.sort((left, right) => left.name.localeCompare(right.name));

    for (const entry of entries) {
      if (state.scannedFiles >= MAX_FILES || state.bytesRead >= MAX_TOTAL_BYTES || state.findings.length >= MAX_FINDINGS) {
        state.truncated = true;
        return;
      }

      const relativePath = relativeDirectory ? `${relativeDirectory}/${entry.name}` : entry.name;
      if (entry.isSymbolicLink()) continue;

      if (entry.isDirectory()) {
        if (!IGNORED_DIRECTORIES.has(entry.name.toLowerCase())) {
          await visit(path.join(directory, entry.name), relativePath);
        }
        continue;
      }

      if (!entry.isFile() || !isScannableFile(entry.name)) continue;

      const filePath = path.join(directory, entry.name);
      const fileStat = await fs.stat(filePath);
      if (fileStat.size > MAX_FILE_BYTES) {
        state.skippedLargeFiles += 1;
        continue;
      }
      if (state.bytesRead + fileStat.size > MAX_TOTAL_BYTES) {
        state.truncated = true;
        return;
      }

      const contentBuffer = await fs.readFile(filePath);
      state.bytesRead += contentBuffer.length;
      if (contentBuffer.includes(0)) {
        state.skippedBinaryFiles += 1;
        continue;
      }

      state.scannedFiles += 1;
      const content = contentBuffer.toString('utf8');
      if (path.basename(entry.name).toLowerCase() === 'package.json') {
        state.packageManifests += 1;
        state.declaredDependencies += countPackageDependencies(content, relativePath, state.findings);
      }
      inspectText(content, relativePath, state.findings);
    }
  }

  await visit(repositoryPath, '');

  const severityCounts = state.findings.reduce((counts, finding) => {
    counts[finding.severity] = (counts[finding.severity] || 0) + 1;
    return counts;
  }, { critical: 0, high: 0, medium: 0, low: 0 });

  return {
    repository: path.basename(repositoryPath),
    path: path.relative(realRoot, repositoryPath).split(path.sep).join('/') || '.',
    scannedAt: new Date().toISOString(),
    summary: {
      filesScanned: state.scannedFiles,
      bytesRead: state.bytesRead,
      packageManifests: state.packageManifests,
      declaredDependencies: state.declaredDependencies,
      findings: state.findings.length,
      severityCounts,
      skippedLargeFiles: state.skippedLargeFiles,
      skippedBinaryFiles: state.skippedBinaryFiles,
      truncated: state.truncated
    },
    findings: state.findings
  };
}

async function scanGitHubRepository(repositoryUrl) {
  const repository = parseGitHubRepositoryUrl(repositoryUrl);
  let temporaryRoot;

  try {
    temporaryRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'secguard-github-scan-'));
    const isolatedGitConfig = path.join(temporaryRoot, 'gitconfig');
    const checkoutPath = path.join(temporaryRoot, 'checkout');
    await fs.writeFile(isolatedGitConfig, '');
    await clonePublicRepository(repository.cloneUrl, checkoutPath, isolatedGitConfig);

    const result = await scanLocalRepository({
      allowedRoot: temporaryRoot,
      repoPath: 'checkout'
    });
    return {
      ...result,
      repository: `${repository.owner}/${repository.repository}`,
      source: repository.source
    };
  } finally {
    if (temporaryRoot) {
      await fs.rm(temporaryRoot, { recursive: true, force: true });
    }
  }
}

module.exports = { parseGitHubRepositoryUrl, scanGitHubRepository, scanLocalRepository };
