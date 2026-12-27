export type FieldType =
  | 'integer'
  | 'number'
  | 'boolean'
  | 'string'
  | 'name'
  | 'email'
  | 'datetime'
  | readonly string[];
export type RecordSchema = Readonly<Record<string, FieldType>>;

/** The response shape a probed endpoint should have. */
export interface DecoySchema {
  resource: string;
  shape: 'list' | 'item' | 'object';
  fields: RecordSchema;
  /** The id in the path, such as 42 in /users/42. Only set for items. */
  id?: string | number;
}

type JsonRecord = Record<string, unknown>;

const MAX_RECORDS = 20;

const RESOURCES = new Map<string, RecordSchema>([
  ['user', {
    id: 'integer', name: 'name', email: 'email',
    role: ['user', 'editor', 'admin'], active: 'boolean', created_at: 'datetime',
  }],
  ['customer', {
    id: 'integer', name: 'name', email: 'email',
    plan: ['free', 'pro', 'enterprise'], lifetime_value: 'number', created_at: 'datetime',
  }],
  ['order', {
    id: 'integer', customer_id: 'integer', total: 'number',
    currency: ['USD', 'EUR', 'GBP'], status: ['pending', 'paid', 'shipped', 'refunded'],
    created_at: 'datetime',
  }],
  ['product', {
    id: 'integer', name: 'string', sku: 'string', price: 'number',
    in_stock: 'boolean', updated_at: 'datetime',
  }],
  ['invoice', {
    id: 'integer', customer_id: 'integer', amount_due: 'number',
    status: ['draft', 'open', 'paid', 'void'], due_at: 'datetime',
  }],
  ['payment', {
    id: 'integer', order_id: 'integer', amount: 'number',
    method: ['card', 'bank_transfer', 'paypal'], status: ['succeeded', 'pending', 'failed'],
    created_at: 'datetime',
  }],
  ['report', {
    id: 'integer', title: 'string', format: ['csv', 'pdf', 'xlsx'],
    status: ['ready', 'processing'], generated_at: 'datetime',
  }],
]);
RESOURCES.set('account', RESOURCES.get('customer')!);
RESOURCES.set('transaction', RESOURCES.get('payment')!);

const GENERIC_FIELDS: RecordSchema = {
  id: 'integer', name: 'string', status: ['active', 'inactive'], created_at: 'datetime',
};
const SYSTEM_FIELDS: RecordSchema = {
  service: 'string', environment: ['production', 'staging'], version: 'string',
  debug: 'boolean', region: ['us-east-1', 'eu-west-1'], uptime_seconds: 'integer',
  started_at: 'datetime',
};

const SYSTEM_SEGMENT = /^(?:\.|wp-)|^(?:admin|config|debug|env|health|settings|status)\b/;
const IGNORED_SEGMENT = /^(?:api|v\d+|rest|public|internal|export|dump|download|list|search|all)$/;
const ID_SEGMENT = /^(?:\d{1,15}|[0-9a-f]{8}-[0-9a-f-]{27})$/;

/** Works out from the path what a real endpoint would return. */
export function inferDecoySchema(pathname: string): DecoySchema {
  const segments = pathname.toLowerCase().split('/').filter(Boolean);
  const meaningful = segments.filter((segment) => !IGNORED_SEGMENT.test(segment));

  // The last known resource wins, so /users/7/orders returns orders.
  for (let i = meaningful.length - 1; i >= 0; i--) {
    const fields = RESOURCES.get(singular(meaningful[i]));
    if (fields) {
      return withShape(meaningful[i], fields, meaningful[i + 1]);
    }
  }

  if (meaningful.length === 0 || meaningful.some((part) => SYSTEM_SEGMENT.test(part))) {
    return { resource: 'system', shape: 'object', fields: SYSTEM_FIELDS };
  }

  const last = meaningful[meaningful.length - 1];
  return meaningful.length > 1 && ID_SEGMENT.test(last)
    ? withShape(meaningful[meaningful.length - 2], GENERIC_FIELDS, last)
    : withShape(last, GENERIC_FIELDS);
}

function withShape(resource: string, fields: RecordSchema, next = ''): DecoySchema {
  if (!ID_SEGMENT.test(next)) {
    return { resource, shape: 'list', fields };
  }
  return { resource, shape: 'item', fields, id: /^\d+$/.test(next) ? Number(next) : next };
}

function singular(segment: string): string {
  return segment.replace(/s$/, '');
}

/** Describes the schema to the model. */
export function describeSchema(schema: DecoySchema): string {
  const record = JSON.stringify(
    Object.fromEntries(
      Object.entries(schema.fields).map(([name, type]) => [
        name,
        typeof type === 'string' ? DESCRIPTIONS[type] : `one of: ${type.join(', ')}`,
      ]),
    ),
  );
  return schema.shape === 'list'
    ? `{"data": [3 to 5 records shaped like ${record}], "total": integer, "page": 1}`
    : record;
}

const DESCRIPTIONS = {
  integer: 'integer',
  number: 'number',
  boolean: 'true or false',
  string: 'string',
  name: "a person's full name",
  email: 'email address',
  datetime: 'ISO 8601 UTC timestamp',
} as const;

/**
 * Returns the payload reduced to the fields in the schema, or undefined when a
 * field is missing or has the wrong type.
 */
export function matchSchema(payload: unknown, schema: DecoySchema): JsonRecord | undefined {
  if (!isRecord(payload)) {
    return undefined;
  }
  if (schema.shape !== 'list') {
    return matchRecord(payload, schema);
  }

  const { data, total } = payload;
  if (!Array.isArray(data) || data.length === 0 || data.length > MAX_RECORDS) {
    return undefined;
  }
  const records = data.map((record) => matchRecord(record, schema));
  if (records.includes(undefined)) {
    return undefined;
  }
  return {
    data: records,
    total: Number.isSafeInteger(total) && (total as number) >= data.length ? total : data.length,
    page: 1,
  };
}

function matchRecord(value: unknown, schema: DecoySchema): JsonRecord | undefined {
  if (!isRecord(value)) {
    return undefined;
  }
  const record: JsonRecord = {};
  for (const [name, type] of Object.entries(schema.fields)) {
    // Whatever id the model invents, an item has the id that was asked for.
    if (name === 'id' && schema.id !== undefined) {
      record[name] = schema.id;
    } else if (matchesType(value[name], type)) {
      record[name] = value[name];
    } else {
      return undefined;
    }
  }
  return record;
}

function matchesType(value: unknown, type: FieldType): boolean {
  switch (type) {
    case 'integer':
      return Number.isSafeInteger(value);
    case 'number':
      return typeof value === 'number' && Number.isFinite(value);
    case 'boolean':
      return typeof value === 'boolean';
    case 'string':
    case 'name':
      return typeof value === 'string' && value.trim() !== '';
    case 'email':
      return typeof value === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
    case 'datetime':
      return (
        typeof value === 'string' &&
        /^\d{4}-\d{2}-\d{2}T/.test(value) &&
        !Number.isNaN(Date.parse(value))
      );
    default:
      return type.includes(value as string);
  }
}

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const NAMES = [
  'Maya Thompson', 'Daniel Reyes', 'Priya Nair', 'Owen Clarke',
  'Sofia Marin', 'Lucas Weber', 'Hannah Kim', 'Tomas Novak',
];
const WORDS = ['Atlas', 'Harbor', 'Summit', 'Cedar', 'Northwind', 'Lumen', 'Orchard', 'Vertex'];

/** Builds a payload that fits the schema. The same seed gives the same data. */
export function synthesizeDecoy(schema: DecoySchema, seed: string, now = Date.now()): JsonRecord {
  const random = seededRandom(seed);
  const today = Math.floor(now / 86_400_000) * 86_400_000;
  if (schema.shape !== 'list') {
    return synthesizeRecord(schema, random, today, 0);
  }

  const count = 3 + Math.floor(random() * 3);
  const firstId = 1_000 + Math.floor(random() * 9_000);
  return {
    data: Array.from({ length: count }, (_, i) =>
      synthesizeRecord(schema, random, today, firstId + i),
    ),
    total: count + Math.floor(random() * 400),
    page: 1,
  };
}

function synthesizeRecord(
  schema: DecoySchema,
  random: () => number,
  today: number,
  id: number,
): JsonRecord {
  const pick = <T>(values: readonly T[]) => values[Math.floor(random() * values.length)];
  const person = pick(NAMES);
  const record: JsonRecord = {};
  for (const [name, type] of Object.entries(schema.fields)) {
    if (name === 'id') {
      record[name] = schema.id ?? id;
    } else if (name === 'version') {
      record[name] = `2.${Math.floor(random() * 20)}.${Math.floor(random() * 10)}`;
    } else if (name === 'sku') {
      record[name] = `SKU-${10_000 + Math.floor(random() * 90_000)}`;
    } else if (type === 'integer') {
      record[name] = 1_000 + Math.floor(random() * 90_000);
    } else if (type === 'number') {
      record[name] = Math.round(random() * 50_000 + 500) / 100;
    } else if (type === 'boolean') {
      record[name] = random() < 0.7;
    } else if (type === 'string') {
      record[name] = pick(WORDS);
    } else if (type === 'name') {
      record[name] = person;
    } else if (type === 'email') {
      record[name] = `${person.toLowerCase().replace(' ', '.')}@example.com`;
    } else if (type === 'datetime') {
      record[name] = new Date(today - Math.floor(random() * 90 * 86_400) * 1_000).toISOString();
    } else {
      record[name] = pick(type);
    }
  }
  return record;
}

/** FNV-1a hash feeding a mulberry32 generator. */
function seededRandom(seed: string): () => number {
  let state = 0x811c9dc5;
  for (let i = 0; i < seed.length; i++) {
    state = Math.imul(state ^ seed.charCodeAt(i), 0x01000193);
  }
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
}
