import { vi } from 'vitest';

/** The parts of Durable Object storage that the Worker uses, in memory. */
export function memoryStorage() {
  const store = new Map<string, unknown>();
  let alarm: number | undefined;
  return {
    store,
    get alarmAt() {
      return alarm;
    },
    kv: {
      get: (key: string) => structuredClone(store.get(key)),
      put: vi.fn((key: string, value: unknown) => {
        store.set(key, structuredClone(value));
      }),
    },
    setAlarm: vi.fn(async (at: number) => {
      alarm = at;
    }),
    deleteAll: vi.fn(async () => {
      store.clear();
      alarm = undefined;
    }),
  };
}

type Storage = ReturnType<typeof memoryStorage>;
type ObjectClass<T> = new (ctx: DurableObjectState, env: unknown) => T;

/** A namespace that runs the real class against in-memory storage. */
export function memoryNamespace<T extends object>(Class: ObjectClass<T>) {
  const storages = new Map<string, Storage>();
  const instances = new Map<string, T>();
  const getByName = vi.fn((name: string) => {
    if (!storages.has(name)) storages.set(name, memoryStorage());
    if (!instances.has(name)) {
      const ctx = { storage: storages.get(name) } as unknown as DurableObjectState;
      instances.set(name, new Class(ctx, {}));
    }
    return instances.get(name)!;
  });
  return {
    getByName,
    storages,
    /** Drops the instances but keeps their storage, as hibernation does. */
    hibernate: () => instances.clear(),
  };
}
