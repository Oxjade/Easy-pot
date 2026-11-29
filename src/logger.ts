import { appendFile, mkdir } from 'node:fs/promises';
import { dirname } from 'node:path';
import type { Hit } from './types.js';

/** Appends one JSON line per decoy hit. Failures are logged, never thrown — a full disk shouldn't take the proxy down. */
export class HitLogger {
  private ready: Promise<unknown>;
  private queue: Promise<unknown> = Promise.resolve();

  constructor(private path: string) {
    this.ready = path ? mkdir(dirname(path), { recursive: true }) : Promise.resolve();
  }

  log(hit: Hit): void {
    if (!this.path) return;
    const line = JSON.stringify(hit) + '\n';
    this.queue = this.queue.then(() => this.ready).then(() => appendFile(this.path, line))
      .catch(err => console.error('[easypot] hit log:', (err as Error).message));
  }
}
