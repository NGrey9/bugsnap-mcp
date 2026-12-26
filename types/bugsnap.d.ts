export type BugSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface ViewportInfo {
  width: number;
  height: number;
  devicePixelRatio?: number;
}

export interface PageContext {
  url: string;
  title?: string;
  userAgent?: string;
  language?: string;
  viewport?: ViewportInfo;
  framework?: string | null;
  referrer?: string;
}

export interface ConsoleEntry {
  timestamp: string;
  level: 'error' | 'warn' | 'info' | 'log' | 'unhandledrejection' | 'exception';
  message: string;
  stack?: string;
  source?: string;
  args?: unknown[];
}

export interface NetworkFailureEntry {
  timestamp: string;
  method: string;
  url: string;
  status: number;
  statusText?: string;
  durationMs?: number;
  type?: 'fetch' | 'xhr' | 'resource' | 'other';
  error?: string;
  requestHeaders?: Record<string, string>;
  responseHeaders?: Record<string, string>;
  requestBody?: unknown;
  responseBody?: unknown;
}

export interface DomTargetInfo {
  selector: string;
  tagName?: string;
  id?: string;
  classes?: string[];
  textSnippet?: string;
  ariaLabel?: string;
  componentHint?: string | null;
  rect?: { x: number; y: number; width: number; height: number };
}

export interface ReproStep {
  timestamp: string;
  action: 'click' | 'input' | 'navigation' | 'submit' | 'custom' | string;
  target?: string;
  detail?: string;
}

export interface RedactionReport {
  totalRedactions: number;
  countsByCategory: Record<string, number>;
  fieldsRedacted: string[];
  zeroLeakVerified: boolean;
  redactedAt: string;
}

export interface BugSnapBundle {
  schemaVersion: '1.0.0';
  id: string;
  capturedAt: string;
  title: string;
  notes?: string;
  severity: BugSeverity;
  page: PageContext;
  domTarget?: DomTargetInfo | null;
  consoleEntries: ConsoleEntry[];
  networkFailures: NetworkFailureEntry[];
  reproSteps: ReproStep[];
  redactionReport?: RedactionReport;
}

export interface RedactionResult<T = BugSnapBundle> {
  redacted: T;
  report: RedactionReport;
}

export interface ZeroLeakCheckResult {
  clean: boolean;
  findings: Array<{ category: string; snippet: string }>;
}

export interface GitHubIssueOutput {
  title: string;
  body: string;
  labels: string[];
  redactionReport: RedactionReport;
}

export interface LinearIssuePayload {
  query: string;
  variables: {
    input: {
      title: string;
      description: string;
      priority: 1 | 2 | 3 | 4;
      teamId?: string;
      labelIds?: string[];
    };
  };
  metadata: {
    bugSnapId: string;
    mcpUri: string;
    severity: BugSeverity;
    redactionReport: RedactionReport;
  };
}
