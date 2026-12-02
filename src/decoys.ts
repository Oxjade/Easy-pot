import type { DecoyDef, ReqCtx } from './types.js';

// Web Crypto, not node:crypto, so this file also runs in edge runtimes (Next.js middleware, Cloudflare Workers).
const bytes = (n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n));
const hex = (n: number) => Array.from(bytes(n), b => b.toString(16).padStart(2, '0')).join('');
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const b64 = (n: number) => Array.from(bytes(Math.ceil(n * 4 / 3)), b => B64[b % 62]).join('');

/**
 * Half a dozen classic decoys, so EasyPot is useful the moment you point it at a site: an
 * exposed .env file, a .git directory, a database backup, an AWS credentials file and an admin
 * login. Each fake secret is generated once at startup, so every install's are different, but
 * they are not unique per visitor and never tracked — that's the paid product's job.
 */
export function builtinDecoys(): DecoyDef[] {
  const awsKey = `AKIA${hex(10).toUpperCase().slice(0, 16)}`;
  const awsSecret = b64(30);
  const dbPass = hex(9);
  const adminHash = `$2y$10$${b64(22)}`;
  return [
    {
      id: 'env-file', paths: ['/.env', '/.env.local', '/.env.production', '/.env.backup'], contentType: 'text/plain; charset=utf-8',
      body: `APP_ENV=production\nAPP_DEBUG=false\n\nDB_CONNECTION=pgsql\nDB_HOST=db-prod.internal\nDB_DATABASE=app_prod\nDB_USERNAME=app\nDB_PASSWORD=${dbPass}\n\nAWS_ACCESS_KEY_ID=${awsKey}\nAWS_SECRET_ACCESS_KEY=${awsSecret}\nAWS_DEFAULT_REGION=us-east-1\n`,
    },
    {
      id: 'git-config', paths: ['/.git/config'], contentType: 'text/plain; charset=utf-8',
      body: `[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote "origin"]\n\turl = git@github.com:acme/app.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch "main"]\n\tremote = origin\n\tmerge = refs/heads/main\n`,
    },
    { id: 'git-head', paths: ['/.git/HEAD'], contentType: 'text/plain; charset=utf-8', body: 'ref: refs/heads/main\n' },
    {
      id: 'aws-credentials', paths: ['/.aws/credentials'], contentType: 'text/plain; charset=utf-8',
      body: `[default]\naws_access_key_id = ${awsKey}\naws_secret_access_key = ${awsSecret}\nregion = us-east-1\n`,
    },
    {
      id: 'database-backup', paths: ['/backup.sql', '/db.sql', '/dump.sql', '/backup.zip'], contentType: 'application/sql',
      body: `-- MySQL dump 10.19\nCREATE TABLE users (id int, email varchar(255), password_hash varchar(255));\nINSERT INTO users VALUES (1,'admin@acme.com','${adminHash}');\n`,
    },
    {
      id: 'admin-login', paths: ['/admin', '/admin/', '/wp-login.php', '/wp-admin', '/wp-admin/'], contentType: 'text/html; charset=utf-8',
      body: `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Admin</title></head><body style="font-family:-apple-system,sans-serif;max-width:340px;margin:12vh auto;padding:28px;border:1px solid #ddd;border-radius:4px">` +
        `<h2 style="margin-top:0">Admin sign in</h2><form method="post"><label>Username<br><input name="username" style="width:100%;margin:4px 0 12px;padding:6px"></label>` +
        `<label>Password<br><input name="password" type="password" style="width:100%;margin:4px 0 16px;padding:6px"></label><button style="width:100%;padding:8px">Sign in</button></form></body></html>`,
    },
  ];
}

export interface DecoyMatch { decoy: DecoyDef }

export class DecoyRouter {
  private exact = new Map<string, DecoyDef>();
  private prefixed: { prefix: string; decoy: DecoyDef }[] = [];
  readonly all: DecoyDef[];

  /** @param exclude paths that must always reach your app, never a decoy (case-insensitive, exact). */
  private skip: Set<string>;

  constructor(decoys: DecoyDef[], exclude: string[] = []) {
    this.all = decoys;
    const skip = this.skip = new Set(exclude.map(p => p.toLowerCase()));
    for (const d of decoys) {
      for (const raw of d.paths) {
        const p = raw.toLowerCase();
        if (skip.has(p)) continue;
        if (p.endsWith('*')) this.prefixed.push({ prefix: p.slice(0, -1), decoy: d });
        else this.exact.set(p, d);
      }
    }
    // Longest prefix first, so a more specific decoy wins over a broader one.
    this.prefixed.sort((a, b) => b.prefix.length - a.prefix.length);
  }

  /** Stop serving a decoy on this exact path, e.g. because it turned out to be a real page. */
  disablePath(path: string, owner: DecoyDef): void {
    const p = path.toLowerCase();
    if (this.exact.get(p) === owner) this.exact.delete(p);
  }

  /** Serve this decoy on this exact path again, unless it's excluded or something else answers it. */
  enablePath(path: string, owner: DecoyDef): void {
    const p = path.toLowerCase();
    if (!this.skip.has(p) && !this.exact.has(p)) this.exact.set(p, owner);
  }

  match(ctx: ReqCtx): DecoyMatch | undefined {
    const p = ctx.path.toLowerCase().replace(/\/{2,}/g, '/');
    const exact = this.exact.get(p);
    if (exact) return { decoy: exact };
    const prefixed = this.prefixed.find(x => p.startsWith(x.prefix));
    return prefixed ? { decoy: prefixed.decoy } : undefined;
  }
}
