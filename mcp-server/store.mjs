/**
 * BugSnap MCP — SQLite Persistence Store (Node 24 built-in node:sqlite)
 *
 * Uses WAL mode + busy_timeout so the Local HTTP Collector and MCP stdio
 * server process can safely share the exact same SQLite file concurrently.
 * Defense-in-depth: EVERY bundle is passed through redactBugBundle() and
 * verifyZeroLeak() before touching SQLite.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { extractDomain, redactBugBundle, verifyZeroLeak } from '../core/index.mjs';

export function getDefaultDataDir() {
  return process.env.BUGSNAP_DATA_DIR || path.join(os.homedir(), '.bugsnap-mcp');
}

export function getDefaultDbPath() {
  return process.env.BUGSNAP_DB_PATH || path.join(getDefaultDataDir(), 'bugsnaps.sqlite');
}

/**
 * Builds a single searchable text blob from a redacted bundle for fast LIKE queries.
 * @param {import('../types/bugsnap.d.ts').BugSnapBundle} bundle
 * @returns {string}
 */
function buildSearchableText(bundle) {
  const parts = [
    bundle.id,
    bundle.title,
    bundle.notes || '',
    bundle.page?.url || '',
    bundle.page?.title || '',
    bundle.page?.framework || '',
    bundle.domTarget?.selector || '',
    bundle.domTarget?.componentHint || ''
  ];
  for (const c of bundle.consoleEntries || []) {
    parts.push(c.level, c.message || '', c.stack || '', c.source || '');
  }
  for (const n of bundle.networkFailures || []) {
    parts.push(n.method, String(n.status), n.url || '', n.error || '');
  }
  return parts.filter(Boolean).join('\n');
}

export class BugSnapStore {
  /**
   * @param {{ dbPath?: string }} [options]
   */
  constructor(options = {}) {
    this.dbPath = options.dbPath || getDefaultDbPath();
    if (this.dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(this.dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(this.dbPath);
    if (this.dbPath !== ':memory:') {
      this.db.exec('PRAGMA journal_mode = WAL;');
      this.db.exec('PRAGMA synchronous = NORMAL;');
    }
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this._migrate();
  }

  _migrate() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS bug_snaps (
        id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        captured_at TEXT NOT NULL,
        title TEXT NOT NULL,
        url TEXT NOT NULL,
        domain TEXT NOT NULL,
        severity TEXT NOT NULL,
        console_error_count INTEGER NOT NULL DEFAULT 0,
        network_error_count INTEGER NOT NULL DEFAULT 0,
        redaction_count INTEGER NOT NULL DEFAULT 0,
        bundle_json TEXT NOT NULL,
        searchable_text TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_bug_snaps_captured_at ON bug_snaps (captured_at DESC);
      CREATE INDEX IF NOT EXISTS idx_bug_snaps_domain ON bug_snaps (domain);
      CREATE INDEX IF NOT EXISTS idx_bug_snaps_severity ON bug_snaps (severity);
    `);
  }

  /**
   * Redacts, verifies zero-leak, and saves (upserts) a bug snap bundle.
   * @param {any} rawBundle
   */
  saveSnap(rawBundle) {
    const { redacted, report } = redactBugBundle(rawBundle);
    const check = verifyZeroLeak(redacted);
    if (!check.clean) {
      throw new Error(
        `Zero-leak verification failed before persistence: ${check.findings.map((f) => f.category).join(', ')}`
      );
    }

    const now = new Date().toISOString();
    const domain = extractDomain(redacted.page.url);
    const consoleErrorCount = redacted.consoleEntries.length;
    const networkErrorCount = redacted.networkFailures.length;
    const bundleJson = JSON.stringify(redacted);
    const searchableText = buildSearchableText(redacted);

    const stmt = this.db.prepare(`
      INSERT INTO bug_snaps (
        id, created_at, updated_at, captured_at, title, url, domain, severity,
        console_error_count, network_error_count, redaction_count, bundle_json, searchable_text
      ) VALUES (
        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
      )
      ON CONFLICT(id) DO UPDATE SET
        updated_at = excluded.updated_at,
        captured_at = excluded.captured_at,
        title = excluded.title,
        url = excluded.url,
        domain = excluded.domain,
        severity = excluded.severity,
        console_error_count = excluded.console_error_count,
        network_error_count = excluded.network_error_count,
        redaction_count = excluded.redaction_count,
        bundle_json = excluded.bundle_json,
        searchable_text = excluded.searchable_text
    `);

    stmt.run(
      redacted.id,
      now,
      now,
      redacted.capturedAt,
      redacted.title,
      redacted.page.url,
      domain,
      redacted.severity,
      consoleErrorCount,
      networkErrorCount,
      report.totalRedactions,
      bundleJson,
      searchableText
    );

    return {
      id: redacted.id,
      uri: `bugsnap://snap/${redacted.id}`,
      bundle: redacted,
      redactionReport: report
    };
  }

  /**
   * Retrieves a full redacted bug bundle by ID.
   * @param {string} id
   * @returns {import('../types/bugsnap.d.ts').BugSnapBundle | null}
   */
  getSnap(id) {
    if (typeof id !== 'string' || !id.trim()) return null;
    const row = this.db.prepare('SELECT bundle_json FROM bug_snaps WHERE id = ?').get(id.trim());
    if (!row || typeof row.bundle_json !== 'string') return null;
    return JSON.parse(row.bundle_json);
  }

  /**
   * Lists stored bug snaps with optional filters.
   * @param {{ limit?: number, offset?: number, domain?: string, severity?: string, query?: string }} [filters]
   */
  listSnaps(filters = {}) {
    const limit = Math.min(100, Math.max(1, Number(filters.limit) || 20));
    const offset = Math.max(0, Number(filters.offset) || 0);
    const clauses = [];
    const params = [];

    if (filters.domain && typeof filters.domain === 'string') {
      clauses.push('LOWER(domain) = LOWER(?)');
      params.push(filters.domain.trim());
    }
    if (filters.severity && typeof filters.severity === 'string') {
      clauses.push('LOWER(severity) = LOWER(?)');
      params.push(filters.severity.trim());
    }
    if (filters.query && typeof filters.query === 'string' && filters.query.trim()) {
      clauses.push('LOWER(searchable_text) LIKE LOWER(?)');
      params.push(`%${filters.query.trim()}%`);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(`
        SELECT id, captured_at, created_at, title, url, domain, severity,
               console_error_count, network_error_count, redaction_count
        FROM bug_snaps
        ${whereSql}
        ORDER BY captured_at DESC, created_at DESC
        LIMIT ? OFFSET ?
      `)
      .all(...params, limit, offset);

    const countRow = this.db
      .prepare(`SELECT COUNT(*) AS total FROM bug_snaps ${whereSql}`)
      .get(...params);

    return {
      total: Number(countRow?.total || 0),
      items: rows.map((r) => ({
        id: String(r.id),
        uri: `bugsnap://snap/${r.id}`,
        title: String(r.title),
        url: String(r.url),
        domain: String(r.domain),
        severity: String(r.severity),
        capturedAt: String(r.captured_at),
        consoleErrorCount: Number(r.console_error_count),
        networkErrorCount: Number(r.network_error_count),
        redactionCount: Number(r.redaction_count)
      }))
    };
  }

  /**
   * Searches console errors/warnings (and optional failed network statuses) across stored snaps.
   * @param {{ query?: string, level?: string, statusMin?: number, limit?: number }} [filters]
   */
  searchConsoleErrors(filters = {}) {
    const limit = Math.min(100, Math.max(1, Number(filters.limit) || 25));
    const q = typeof filters.query === 'string' ? filters.query.trim().toLowerCase() : '';
    const levelFilter = typeof filters.level === 'string' && filters.level.trim() ? filters.level.trim().toLowerCase() : null;
    const statusMin = Number.isFinite(Number(filters.statusMin)) ? Number(filters.statusMin) : null;

    const rows = this.db
      .prepare(`
        SELECT id, title, url, domain, severity, captured_at, bundle_json
        FROM bug_snaps
        ORDER BY captured_at DESC
        LIMIT 250
      `)
      .all();

    const matches = [];

    for (const row of rows) {
      if (matches.length >= limit) break;
      /** @type {import('../types/bugsnap.d.ts').BugSnapBundle} */
      const bundle = JSON.parse(String(row.bundle_json));

      if (statusMin !== null) {
        const hasStatusMatch = (bundle.networkFailures || []).some((n) => Number(n.status) >= statusMin);
        if (!hasStatusMatch) continue;
      }

      for (const entry of bundle.consoleEntries || []) {
        if (matches.length >= limit) break;
        if (levelFilter && String(entry.level).toLowerCase() !== levelFilter) continue;

        const haystack = `${entry.message || ''}\n${entry.stack || ''}\n${entry.source || ''}`.toLowerCase();
        if (q && !haystack.includes(q)) continue;

        matches.push({
          snapId: bundle.id,
          uri: `bugsnap://snap/${bundle.id}`,
          snapTitle: bundle.title,
          pageUrl: bundle.page.url,
          severity: bundle.severity,
          timestamp: entry.timestamp,
          level: entry.level,
          message: entry.message,
          ...(entry.stack ? { stack: entry.stack.slice(0, 800) } : {}),
          ...(entry.source ? { source: entry.source } : {})
        });
      }
    }

    return {
      query: q || null,
      level: levelFilter,
      totalMatches: matches.length,
      matches
    };
  }

  /**
   * Deletes a snap by ID.
   * @param {string} id
   * @returns {boolean}
   */
  deleteSnap(id) {
    if (typeof id !== 'string' || !id.trim()) return false;
    const result = this.db.prepare('DELETE FROM bug_snaps WHERE id = ?').run(id.trim());
    return Number(result.changes || 0) > 0;
  }

  countSnaps() {
    const row = this.db.prepare('SELECT COUNT(*) AS total FROM bug_snaps').get();
    return Number(row?.total || 0);
  }

  close() {
    try {
      this.db.close();
    } catch {
      // ignore double close
    }
  }
}
