/** A decoy endpoint: one or more paths that get a canned fake response instead of your real app. */
export interface DecoyDef {
  /** A short name, used in the hit log. */
  id: string;
  /** Exact paths (case-insensitive), or a path ending in "*" to match a prefix, e.g. "/api/internal/*". */
  paths: string[];
  status?: number;
  contentType?: string;
  headers?: Record<string, string>;
  body: string;
}

export interface ReqCtx {
  ts: number;
  method: string;
  /** Path and query string as received. */
  url: string;
  /** Path only, decoded once, used for matching. */
  path: string;
  ip: string;
  ua: string;
}

/** One line EasyPot writes to the hit log every time a decoy is served. */
export interface Hit {
  ts: string;
  ip: string;
  method: string;
  path: string;
  decoy: string;
  user_agent: string;
}
