import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export const SUPPORTED_EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs', '.jsx',
  '.ts', '.mts', '.cts', '.tsx',
  '.py',
  '.go',
  '.java', '.kt',
  '.rb',
  '.php',
]);

export const DEFAULT_IGNORE_DIRS = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  'dist',
  'build',
  'out',
  'coverage',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  '.cache',
  'vendor',
  'target',
  '__pycache__',
  '.venv',
  'venv',
  'env',
  '.idea',
  '.vscode',
]);

export const MAX_FILE_BYTES = 1024 * 1024; // 1 MiB safety cap

export function toPosixPath(p) {
  return p.split(path.sep).join('/');
}

export function detectLanguage(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  if (['.js', '.mjs', '.cjs', '.jsx'].includes(ext)) return 'javascript';
  if (['.ts', '.mts', '.cts', '.tsx'].includes(ext)) return 'typescript';
  if (ext === '.py') return 'python';
  if (ext === '.go') return 'go';
  if (ext === '.java' || ext === '.kt') return 'java';
  if (ext === '.rb') return 'ruby';
  if (ext === '.php') return 'php';
  return 'unknown';
}

export function shouldIgnoreFileName(name) {
  const lower = name.toLowerCase();
  return (
    lower.endsWith('.min.js') ||
    lower.endsWith('.bundle.js') ||
    lower.endsWith('.d.ts') ||
    lower.endsWith('.map')
  );
}

/**
 * Recursively collects supported source files in deterministic sorted order.
 */
export function collectFiles(targetPath, options = {}) {
  const ignorePatterns = options.ignore || [];
  const absTarget = path.resolve(targetPath);
  if (!fs.existsSync(absTarget)) {
    throw new Error(`Target path does not exist: ${targetPath}`);
  }
  const stat = fs.statSync(absTarget);
  if (stat.isFile()) {
    const ext = path.extname(absTarget).toLowerCase();
    if (!SUPPORTED_EXTENSIONS.has(ext) || stat.size > MAX_FILE_BYTES) {
      return [];
    }
    return [absTarget];
  }

  const results = [];
  const walk = (dir) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      const rel = toPosixPath(path.relative(absTarget, full));
      if (ignorePatterns.some((pat) => matchesSimpleGlob(rel, pat))) continue;

      if (entry.isDirectory()) {
        if (DEFAULT_IGNORE_DIRS.has(entry.name)) continue;
        walk(full);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (!SUPPORTED_EXTENSIONS.has(ext) || shouldIgnoreFileName(entry.name)) continue;
        try {
          const st = fs.statSync(full);
          if (st.size <= MAX_FILE_BYTES) results.push(full);
        } catch {
          // skip unreadable files
        }
      }
    }
  };
  walk(absTarget);
  return results;
}

export function matchesSimpleGlob(relPath, pattern) {
  if (!pattern) return false;
  const normPat = toPosixPath(pattern).replace(/^\.\//, '');
  const escaped = normPat
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '::DOUBLE_STAR::')
    .replace(/\*/g, '[^/]*')
    .replace(/::DOUBLE_STAR::/g, '.*');
  const re = new RegExp(`(^|/)${escaped}(/|$)`);
  return re.test(relPath);
}

/**
 * Strips comments while preserving exact string literals, line numbers, and column offsets.
 * Supports C-style (JS/TS/Go/Java/PHP) and hash-style (Python/Ruby/PHP) comments.
 */
export function stripCommentsPreserveLines(source, language) {
  const isHashLang = language === 'python' || language === 'ruby';
  const isPhp = language === 'php';
  const len = source.length;
  const out = new Array(len);
  let i = 0;

  while (i < len) {
    const ch = source[i];
    const next = i + 1 < len ? source[i + 1] : '';

    // Python triple-quoted strings (skip inside string so # isn't treated as comment)
    if (language === 'python' && (source.startsWith('"""', i) || source.startsWith("'''", i))) {
      const q = source.slice(i, i + 3);
      out[i] = source[i]; out[i + 1] = source[i + 1]; out[i + 2] = source[i + 2];
      i += 3;
      while (i < len && !source.startsWith(q, i)) {
        if (source[i] === '\\' && i + 1 < len) {
          out[i] = source[i]; out[i + 1] = source[i + 1];
          i += 2;
        } else {
          out[i] = source[i];
          i += 1;
        }
      }
      if (i < len) {
        out[i] = source[i]; out[i + 1] = source[i + 1]; out[i + 2] = source[i + 2];
        i += 3;
      }
      continue;
    }

    // String literals: single, double, or backtick
    if (ch === '"' || ch === "'" || (!isHashLang && ch === '`')) {
      const quote = ch;
      out[i] = ch;
      i += 1;
      while (i < len) {
        const c = source[i];
        out[i] = c;
        if (c === '\\' && i + 1 < len) {
          out[i + 1] = source[i + 1];
          i += 2;
          continue;
        }
        i += 1;
        if (c === quote) break;
      }
      continue;
    }

    // C-style line comment //
    if (!isHashLang && ch === '/' && next === '/') {
      while (i < len && source[i] !== '\n') {
        out[i] = source[i] === '\r' ? '\r' : ' ';
        i += 1;
      }
      continue;
    }

    // C-style block comment /* ... */
    if (!isHashLang && ch === '/' && next === '*') {
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      while (i < len) {
        if (source[i] === '*' && i + 1 < len && source[i + 1] === '/') {
          out[i] = ' ';
          out[i + 1] = ' ';
          i += 2;
          break;
        }
        out[i] = source[i] === '\n' || source[i] === '\r' ? source[i] : ' ';
        i += 1;
      }
      continue;
    }

    // Hash line comment #
    if ((isHashLang || isPhp) && ch === '#') {
      while (i < len && source[i] !== '\n') {
        out[i] = source[i] === '\r' ? '\r' : ' ';
        i += 1;
      }
      continue;
    }

    out[i] = ch;
    i += 1;
  }
  return out.join('');
}

export function indexToLineCol(source, index) {
  let line = 1;
  let lastNewline = -1;
  for (let i = 0; i < index && i < source.length; i++) {
    if (source[i] === '\n') {
      line += 1;
      lastNewline = i;
    }
  }
  return { line, column: index - lastNewline };
}

export function getLineSnippet(lines, lineNum) {
  const raw = lines[lineNum - 1] ?? '';
  return raw.trim().slice(0, 180);
}

/**
 * Generates a deterministic fingerprint resilient to line shifts in nearby unrelated code.
 */
export function fingerprintFinding(relFile, ruleId, evidence, normalizedSnippet) {
  const normalized = `${toPosixPath(relFile)}|${ruleId}|${String(evidence || '').toLowerCase()}|${String(normalizedSnippet || '').replace(/\s+/g, ' ').trim()}`;
  return crypto.createHash('sha256').update(normalized).digest('hex').slice(0, 24);
}
