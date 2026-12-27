import { DurableObject } from 'cloudflare:workers';
import { withTimeout } from './timeout';

export interface BreakerSettings {
  /** Failures in a row that open the breaker. */
  failureThreshold: number;
  /** How long it stays open before one trial call may go out. */
  openMs: number;
  /** How long a trial may take before another caller gets to try. */
  leaseMs: number;
}

/** Permission for one AI call. Only a half-open trial carries an id. */
export interface Permit {
  trialId?: string;
}

type State =
  | { status: 'closed'; failures: number }
  | { status: 'open'; until: number }
  | { status: 'half-open'; trialId: string; leaseUntil: number };

const STATE_KEY = 'state';
/** One object serves every location, so the call may cross regions. */
const BREAKER_TIMEOUT_MS = 1_000;

/**
 * Shared circuit breaker for Workers AI. The methods are synchronous, so
 * concurrent callers can't both get the trial.
 */
export class AiCircuitBreaker extends DurableObject {
  private state: State;

  constructor(ctx: DurableObjectState, env: unknown) {
    super(ctx, env as never);
    this.state = ctx.storage.kv.get<State>(STATE_KEY) ?? { status: 'closed', failures: 0 };
  }

  /** Returns a permit when the caller may call the AI. */
  acquire({ leaseMs }: Pick<BreakerSettings, 'leaseMs'>): Permit | null {
    const { state } = this;
    if (state.status === 'closed') {
      return {};
    }
    const now = Date.now();
    if (now < (state.status === 'open' ? state.until : state.leaseUntil)) {
      return null;
    }
    // The open period is over, or the last trial never reported back.
    const trialId = crypto.randomUUID();
    this.save({ status: 'half-open', trialId, leaseUntil: now + leaseMs });
    return { trialId };
  }

  report(
    succeeded: boolean,
    { trialId }: Permit,
    { failureThreshold, openMs }: Pick<BreakerSettings, 'failureThreshold' | 'openMs'>,
  ): void {
    const { state } = this;
    if (state.status === 'closed') {
      const failures = succeeded ? 0 : state.failures + 1;
      if (failures >= failureThreshold) {
        this.save({ status: 'open', until: Date.now() + openMs });
      } else if (failures !== state.failures) {
        this.save({ status: 'closed', failures });
      }
    } else if (state.status === 'half-open' && state.trialId === trialId) {
      this.save(
        succeeded
          ? { status: 'closed', failures: 0 }
          : { status: 'open', until: Date.now() + openMs },
      );
    }
    // Anything else is a late result from before the breaker opened, or from a
    // trial whose lease ran out.
  }

  private save(state: State): void {
    this.state = state;
    this.ctx.storage.kv.put(STATE_KEY, state);
  }
}

/** Never throws. When the breaker can't be reached, the AI is not called. */
export async function acquirePermit(
  breaker: DurableObjectNamespace<AiCircuitBreaker>,
  settings: BreakerSettings,
): Promise<Permit | null> {
  try {
    const call = stub(breaker).acquire(settings) as Promise<Permit | null>;
    return await withTimeout(call, BREAKER_TIMEOUT_MS);
  } catch (error) {
    console.error('AI circuit breaker unavailable', error);
    return null;
  }
}

export async function reportResult(
  breaker: DurableObjectNamespace<AiCircuitBreaker>,
  succeeded: boolean,
  permit: Permit,
  settings: BreakerSettings,
): Promise<void> {
  try {
    await stub(breaker).report(succeeded, permit, settings);
  } catch (error) {
    // An unreported trial ends when its lease does.
    console.error('Could not report to the AI circuit breaker', error);
  }
}

function stub(breaker: DurableObjectNamespace<AiCircuitBreaker>) {
  return breaker.getByName('workers-ai');
}
