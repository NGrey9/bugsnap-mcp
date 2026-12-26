/**
 * BugSnap MCP — Page MAIN-world Non-Intrusive Ring-Buffer Capture Hook
 *
 * Injected strictly on-demand via chrome.scripting.executeScript (activeTab permission).
 * Captures:
 * - console.error & console.warn
 * - window.onerror & unhandledrejection
 * - fetch() failures (HTTP >= 400 or network/timeout errors)
 * - XMLHttpRequest failures (HTTP >= 400 or error/timeout)
 * - Click / submit / navigation breadcrumbs (NEVER captures input values!)
 * - Optional interactive DOM Element Picker with CSS selector & React/Vue component hints
 *
 * NOTE: Raw capture is immediately scrubbed 100% locally by BugSnap's Zero-Leak Redactor
 * in the extension before storage, clipboard copy, download, or MCP transmission.
 */
(() => {
  if (window.__BUGSNAP_HOOK_INSTALLED__) {
    return;
  }
  window.__BUGSNAP_HOOK_INSTALLED__ = true;

  const MAX_CONSOLE = 100;
  const MAX_NETWORK = 50;
  const MAX_STEPS = 40;
  const MAX_SNIPPET = 4096;

  const state = {
    armedAt: new Date().toISOString(),
    consoleEntries: [],
    networkFailures: [],
    reproSteps: [],
    domTarget: null
  };

  function pushBounded(arr, item, max) {
    arr.push(item);
    if (arr.length > max) {
      arr.splice(0, arr.length - max);
    }
  }

  function safeSerializeArg(val) {
    if (val === null) return 'null';
    if (val === undefined) return 'undefined';
    if (typeof val === 'string') return val.slice(0, MAX_SNIPPET);
    if (typeof val === 'number' || typeof val === 'boolean') return String(val);
    if (val instanceof Error) {
      return `${val.name}: ${val.message}`;
    }
    try {
      const seen = new WeakSet();
      return JSON.stringify(val, (_k, v) => {
        if (typeof v === 'object' && v !== null) {
          if (seen.has(v)) return '[Circular]';
          seen.add(v);
        }
        return v;
      }).slice(0, MAX_SNIPPET);
    } catch {
      return Object.prototype.toString.call(val);
    }
  }

  function normalizeHeaders(input) {
    const out = {};
    if (!input) return out;
    try {
      if (typeof Headers !== 'undefined' && input instanceof Headers) {
        input.forEach((v, k) => {
          out[k] = String(v);
        });
      } else if (Array.isArray(input)) {
        for (const pair of input) {
          if (Array.isArray(pair) && pair.length >= 2) {
            out[String(pair[0])] = String(pair[1]);
          }
        }
      } else if (typeof input === 'object') {
        for (const [k, v] of Object.entries(input)) {
          out[String(k)] = String(v);
        }
      }
    } catch {
      // ignore malformed headers
    }
    return out;
  }

  function safeBodyPreview(body) {
    if (body === null || body === undefined) return undefined;
    if (typeof body === 'string') return body.slice(0, MAX_SNIPPET);
    if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) {
      return body.toString().slice(0, MAX_SNIPPET);
    }
    if (typeof FormData !== 'undefined' && body instanceof FormData) {
      const obj = {};
      try {
        body.forEach((v, k) => {
          obj[k] = typeof v === 'string' ? v.slice(0, 256) : '[Binary/File]';
        });
      } catch {
        return '[FormData]';
      }
      return obj;
    }
    if (body instanceof ArrayBuffer || ArrayBuffer.isView(body) || (typeof Blob !== 'undefined' && body instanceof Blob)) {
      return '[Binary Payload]';
    }
    return safeSerializeArg(body);
  }

  function computeSelector(el) {
    if (!el || el.nodeType !== 1) return '';
    if (el.id) return `#${CSS.escape ? CSS.escape(el.id) : el.id}`;
    const testId = el.getAttribute('data-testid') || el.getAttribute('data-test-id') || el.getAttribute('data-cy');
    if (testId) return `${el.tagName.toLowerCase()}[data-testid="${testId.replace(/"/g, '\\"')}"]`;

    const segments = [];
    let curr = el;
    let depth = 0;
    while (curr && curr.nodeType === 1 && depth < 5) {
      let seg = curr.tagName.toLowerCase();
      if (curr.id) {
        segments.unshift(`#${curr.id}`);
        break;
      }
      const cls = Array.from(curr.classList || [])
        .filter((c) => c && c.length < 40 && !/^(hover|focus|active)/.test(c))
        .slice(0, 2);
      if (cls.length > 0) {
        seg += `.${cls.join('.')}`;
      }
      if (curr.parentElement) {
        const siblings = Array.from(curr.parentElement.children).filter((s) => s.tagName === curr.tagName);
        if (siblings.length > 1) {
          seg += `:nth-of-type(${siblings.indexOf(curr) + 1})`;
        }
      }
      segments.unshift(seg);
      curr = curr.parentElement;
      depth += 1;
    }
    return segments.join(' > ');
  }

  function detectReactOrVueComponent(el) {
    if (!el) return null;
    try {
      const keys = Object.keys(el);
      const fiberKey = keys.find((k) => k.startsWith('__reactFiber$') || k.startsWith('__reactInternalInstance$'));
      if (fiberKey) {
        let fiber = el[fiberKey];
        let steps = 0;
        while (fiber && steps < 15) {
          const type = fiber.type;
          if (typeof type === 'function' && (type.displayName || type.name)) {
            return `React:${type.displayName || type.name}`;
          }
          if (type && typeof type === 'object' && type.render && (type.displayName || type.render.name)) {
            return `React:${type.displayName || type.render.name}`;
          }
          fiber = fiber.return;
          steps += 1;
        }
      }
      if (el.__vueParentComponent?.type?.name) {
        return `Vue:${el.__vueParentComponent.type.name}`;
      }
    } catch {
      // ignore
    }
    return null;
  }

  function detectFramework() {
    try {
      if (document.getElementById('__next') || window.__NEXT_DATA__) return 'Next.js';
      if (window.__NUXT__) return 'Nuxt';
      if (document.querySelector('[ng-version]')) return 'Angular';
      if (window.__REACT_DEVTOOLS_GLOBAL_HOOK__ || document.querySelector('[data-reactroot]')) return 'React';
      if (window.__VUE__ || document.querySelector('[data-v-app]')) return 'Vue';
      if (document.querySelector('[class*="svelte-"]')) return 'Svelte';
    } catch {
      // ignore
    }
    return null;
  }

  // 1. Hook console.error & console.warn
  for (const level of ['error', 'warn']) {
    const original = console[level];
    if (typeof original === 'function') {
      console[level] = function bugsnapConsoleProxy(...args) {
        try {
          const errObj = args.find((a) => a instanceof Error);
          const msg = args.map(safeSerializeArg).join(' ');
          pushBounded(
            state.consoleEntries,
            {
              timestamp: new Date().toISOString(),
              level,
              message: msg.slice(0, MAX_SNIPPET),
              ...(errObj?.stack ? { stack: String(errObj.stack).slice(0, MAX_SNIPPET) } : {})
            },
            MAX_CONSOLE
          );
        } catch {
          // never disrupt page console
        }
        return original.apply(this, args);
      };
    }
  }

  // 2. Window error & unhandledrejection
  window.addEventListener('error', (event) => {
    try {
      pushBounded(
        state.consoleEntries,
        {
          timestamp: new Date().toISOString(),
          level: 'exception',
          message: String(event.message || 'Uncaught Error').slice(0, MAX_SNIPPET),
          ...(event.error?.stack ? { stack: String(event.error.stack).slice(0, MAX_SNIPPET) } : {}),
          ...(event.filename ? { source: `${event.filename}:${event.lineno || 0}:${event.colno || 0}` } : {})
        },
        MAX_CONSOLE
      );
    } catch {
      // ignore
    }
  });

  window.addEventListener('unhandledrejection', (event) => {
    try {
      const reason = event.reason;
      const message = reason instanceof Error ? `${reason.name}: ${reason.message}` : safeSerializeArg(reason);
      pushBounded(
        state.consoleEntries,
        {
          timestamp: new Date().toISOString(),
          level: 'unhandledrejection',
          message: `Unhandled Rejection: ${message}`.slice(0, MAX_SNIPPET),
          ...(reason instanceof Error && reason.stack ? { stack: String(reason.stack).slice(0, MAX_SNIPPET) } : {})
        },
        MAX_CONSOLE
      );
    } catch {
      // ignore
    }
  });

  // 3. Wrap window.fetch
  if (typeof window.fetch === 'function') {
    const nativeFetch = window.fetch.bind(window);
    window.fetch = async function bugsnapFetchProxy(input, init = {}) {
      const started = performance.now();
      const method = (init?.method || (typeof Request !== 'undefined' && input instanceof Request ? input.method : 'GET') || 'GET').toUpperCase();
      const rawUrl =
        typeof input === 'string'
          ? input
          : input instanceof URL
            ? input.toString()
            : typeof Request !== 'undefined' && input instanceof Request
              ? input.url
              : String(input);
      let resolvedUrl = rawUrl;
      try {
        resolvedUrl = new URL(rawUrl, window.location.href).toString();
      } catch {
        // keep rawUrl
      }

      const requestHeaders = normalizeHeaders(
        init?.headers || (typeof Request !== 'undefined' && input instanceof Request ? input.headers : undefined)
      );
      const requestBody = safeBodyPreview(init?.body);

      try {
        const response = await nativeFetch(input, init);
        if (response.status >= 400) {
          const durationMs = Math.round(performance.now() - started);
          const responseHeaders = normalizeHeaders(response.headers);
          let responseBody;
          try {
            const cloned = response.clone();
            const text = await cloned.text();
            responseBody = text.slice(0, MAX_SNIPPET);
          } catch {
            responseBody = undefined;
          }
          pushBounded(
            state.networkFailures,
            {
              timestamp: new Date().toISOString(),
              type: 'fetch',
              method,
              url: resolvedUrl,
              status: response.status,
              statusText: response.statusText || '',
              durationMs,
              requestHeaders,
              responseHeaders,
              ...(requestBody !== undefined ? { requestBody } : {}),
              ...(responseBody !== undefined ? { responseBody } : {})
            },
            MAX_NETWORK
          );
        }
        return response;
      } catch (err) {
        const durationMs = Math.round(performance.now() - started);
        pushBounded(
          state.networkFailures,
          {
            timestamp: new Date().toISOString(),
            type: 'fetch',
            method,
            url: resolvedUrl,
            status: 0,
            durationMs,
            error: err instanceof Error ? err.message : String(err),
            requestHeaders,
            ...(requestBody !== undefined ? { requestBody } : {})
          },
          MAX_NETWORK
        );
        throw err;
      }
    };
  }

  // 4. Wrap XMLHttpRequest
  if (typeof XMLHttpRequest !== 'undefined') {
    const origOpen = XMLHttpRequest.prototype.open;
    const origSetHeader = XMLHttpRequest.prototype.setRequestHeader;
    const origSend = XMLHttpRequest.prototype.send;

    XMLHttpRequest.prototype.open = function bugsnapXhrOpen(method, url, ...rest) {
      let resolvedUrl = String(url || '');
      try {
        resolvedUrl = new URL(resolvedUrl, window.location.href).toString();
      } catch {
        // keep raw
      }
      this.__bsMeta = {
        method: String(method || 'GET').toUpperCase(),
        url: resolvedUrl,
        requestHeaders: {},
        started: 0
      };
      return origOpen.call(this, method, url, ...rest);
    };

    XMLHttpRequest.prototype.setRequestHeader = function bugsnapXhrHeader(key, value) {
      if (this.__bsMeta) {
        this.__bsMeta.requestHeaders[String(key)] = String(value);
      }
      return origSetHeader.call(this, key, value);
    };

    XMLHttpRequest.prototype.send = function bugsnapXhrSend(body) {
      const meta = this.__bsMeta || { method: 'GET', url: '', requestHeaders: {} };
      meta.started = performance.now();
      meta.requestBody = safeBodyPreview(body);

      const recordFailure = (errorLabel) => {
        try {
          const durationMs = Math.round(performance.now() - meta.started);
          const responseHeaders = {};
          try {
            const rawHdrs = this.getAllResponseHeaders() || '';
            for (const line of rawHdrs.trim().split(/[\r\n]+/)) {
              const idx = line.indexOf(':');
              if (idx > 0) {
                responseHeaders[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
              }
            }
          } catch {
            // ignore
          }
          let responseBody;
          try {
            if (!this.responseType || this.responseType === 'text') {
              responseBody = String(this.responseText || '').slice(0, MAX_SNIPPET);
            }
          } catch {
            // ignore
          }
          pushBounded(
            state.networkFailures,
            {
              timestamp: new Date().toISOString(),
              type: 'xhr',
              method: meta.method,
              url: meta.url,
              status: Number(this.status) || 0,
              statusText: this.statusText || '',
              durationMs,
              ...(errorLabel ? { error: errorLabel } : {}),
              requestHeaders: meta.requestHeaders,
              responseHeaders,
              ...(meta.requestBody !== undefined ? { requestBody: meta.requestBody } : {}),
              ...(responseBody !== undefined ? { responseBody } : {})
            },
            MAX_NETWORK
          );
        } catch {
          // ignore
        }
      };

      this.addEventListener('load', () => {
        if (this.status >= 400) recordFailure('');
      });
      this.addEventListener('error', () => recordFailure('XHR network error'));
      this.addEventListener('timeout', () => recordFailure('XHR timeout'));

      return origSend.call(this, body);
    };
  }

  // 5. Passive interaction breadcrumbs (selector only — NEVER captures form input text!)
  document.addEventListener(
    'click',
    (event) => {
      try {
        const target = event.target instanceof Element ? event.target : null;
        if (!target || target.id === '__bugsnap-picker-overlay') return;
        const selector = computeSelector(target);
        const label = (target.getAttribute('aria-label') || target.textContent || '').trim().slice(0, 60);
        pushBounded(
          state.reproSteps,
          {
            timestamp: new Date().toISOString(),
            action: 'click',
            target: selector,
            ...(label ? { detail: label } : {})
          },
          MAX_STEPS
        );
      } catch {
        // ignore
      }
    },
    true
  );

  // 6. Interactive DOM Element Picker
  window.__BUGSNAP_START_PICKER__ = () => {
    const existing = document.getElementById('__bugsnap-picker-overlay');
    if (existing) existing.remove();

    const overlay = document.createElement('div');
    overlay.id = '__bugsnap-picker-overlay';
    Object.assign(overlay.style, {
      position: 'fixed',
      pointerEvents: 'none',
      border: '2px solid #10b981',
      backgroundColor: 'rgba(16, 185, 129, 0.14)',
      borderRadius: '4px',
      zIndex: '2147483647',
      transition: 'all 60ms ease',
      boxSizing: 'border-box',
      display: 'none'
    });

    const badge = document.createElement('div');
    Object.assign(badge.style, {
      position: 'fixed',
      bottom: '16px',
      right: '16px',
      background: '#0f172a',
      color: '#ecfdf5',
      border: '1px solid #10b981',
      padding: '8px 12px',
      borderRadius: '8px',
      font: '600 12px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace',
      zIndex: '2147483647',
      boxShadow: '0 8px 24px rgba(0,0,0,0.4)'
    });
    badge.textContent = 'BugSnap Picker: Click an element to attach selector (Esc to cancel)';
    document.documentElement.appendChild(overlay);
    document.documentElement.appendChild(badge);

    const cleanup = () => {
      document.removeEventListener('mousemove', onMove, true);
      document.removeEventListener('click', onClick, true);
      document.removeEventListener('keydown', onKey, true);
      overlay.remove();
      badge.remove();
    };

    const onMove = (e) => {
      const el = document.elementFromPoint(e.clientX, e.clientY);
      if (!el || el === overlay || el === badge) return;
      const r = el.getBoundingClientRect();
      overlay.style.display = 'block';
      overlay.style.left = `${r.left}px`;
      overlay.style.top = `${r.top}px`;
      overlay.style.width = `${r.width}px`;
      overlay.style.height = `${r.height}px`;
      badge.textContent = `BugSnap: ${computeSelector(el).slice(0, 72)}`;
    };

    const onClick = (e) => {
      e.preventDefault();
      e.stopPropagation();
      const el = document.elementFromPoint(e.clientX, e.clientY);
      if (el && el !== overlay && el !== badge) {
        const r = el.getBoundingClientRect();
        state.domTarget = {
          selector: computeSelector(el),
          tagName: el.tagName,
          ...(el.id ? { id: el.id } : {}),
          classes: Array.from(el.classList || []).slice(0, 12),
          textSnippet: (el.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 140),
          ...(el.getAttribute('aria-label') ? { ariaLabel: el.getAttribute('aria-label') } : {}),
          componentHint: detectReactOrVueComponent(el),
          rect: { x: Math.round(r.x), y: Math.round(r.y), width: Math.round(r.width), height: Math.round(r.height) }
        };
      }
      cleanup();
    };

    const onKey = (e) => {
      if (e.key === 'Escape') cleanup();
    };

    document.addEventListener('mousemove', onMove, true);
    document.addEventListener('click', onClick, true);
    document.addEventListener('keydown', onKey, true);
    return { pickerActive: true };
  };

  window.__BUGSNAP_CLEAR__ = () => {
    state.consoleEntries.length = 0;
    state.networkFailures.length = 0;
    state.reproSteps.length = 0;
    state.domTarget = null;
    return { cleared: true };
  };

  window.__BUGSNAP_EXPORT__ = () => ({
    capturedAt: new Date().toISOString(),
    page: {
      url: window.location.href,
      title: document.title || '',
      userAgent: navigator.userAgent,
      language: navigator.language,
      viewport: {
        width: window.innerWidth,
        height: window.innerHeight,
        devicePixelRatio: window.devicePixelRatio || 1
      },
      framework: detectFramework(),
      referrer: document.referrer || ''
    },
    domTarget: state.domTarget,
    consoleEntries: state.consoleEntries.slice(),
    networkFailures: state.networkFailures.slice(),
    reproSteps: state.reproSteps.slice()
  });
})();
