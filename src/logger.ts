import { appendFile, mkdir, rename, stat } from 'node:fs/promises';
import { dirname } from 'node:path';
import type { Hit } from './types.js';

/**
 * Appends one JSON line per decoy hit. When the file passes maxBytes it is moved to <path>.1
 * (replacing the previous one) so the log never grows without bound. Failures are logged, never
 * thrown: a full disk shouldn't take the proxy down.
 */
export class HitLogger {
  private queue: Promise<unknown>;
  private size = 0;

  constructor(private path: string, private maxBytes = 0) {
    // "-" writes to standard output, for platforms that collect container output (Kubernetes, ECS, ...).
    this.queue = path && path !== '-'
      ? mkdir(dirname(path), { recursive: true }).then(() => stat(path)).then(s => { this.size = s.size; }, () => { this.size = 0; })
      : Promise.resolve();
  }

  log(hit: Hit): void {
    if (!this.path) return;
    const line = JSON.stringify(hit) + '\n';
    if (this.path === '-') { process.stdout.write(line); return; }
    const bytes = Buffer.byteLength(line);
    this.queue = this.queue.then(async () => {
      if (this.maxBytes && this.size + bytes > this.maxBytes && this.size > 0) {
        await rename(this.path, `${this.path}.1`);
        this.size = 0;
      }
      await appendFile(this.path, line);
      this.size += bytes;
    }).catch(err => console.error('[easypot] hit log:', (err as Error).message));
  }
}
