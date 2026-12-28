/**
 * Labeled traffic. Each cohort is a list of clients, and each client a list of
 * requests with the second they are sent at. These are assumptions about how
 * visitors and scrapers behave, not recordings of real ones.
 */
const BROWSER =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36';

export const SIMULATED_SECONDS = 120;

const PAGES = ['/', '/catalog', '/about', '/pricing', '/blog', '/cart', '/account', '/help'];
const SEARCHES = [
  'running shoes', "women's boots", "O'Brien", 'union station', 'select sizes', 'rock & roll',
  '50% off or more', 'black and white = classic', 'C++ (3rd edition)', 'order by phone',
  '"drop shipping"', 'where to buy tables', "kids' toys -- wooden", 'size 8 or 9', 'a/b testing',
];
const PROBED_PATHS = [
  '/login', '/search', '/api/v1/users', '/api/v1/orders', '/products', '/item', '/api/items',
  '/index.php', '/news', '/article', '/category', '/api/v1/accounts', '/profile', '/report',
  '/download', '/view', '/api/v1/payments', '/list', '/gallery', '/page',
];

/** Repeats the same sequence for the same seed. */
export function seededRandom(seed) {
  let state = seed;
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let mixed = Math.imul(state ^ (state >>> 15), 1 | state);
    mixed = (mixed + Math.imul(mixed ^ (mixed >>> 7), 61 | mixed)) ^ mixed;
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 4_294_967_296;
  };
}

export function buildCohorts(random, probeLists) {
  const between = (min, max) => min + random() * (max - min);
  const whole = (min, max) => Math.floor(between(min, max + 1));
  const pick = (list) => list[whole(0, list.length - 1)];
  let nextIp = 0;
  const newIp = () => `10.${(nextIp >> 16) & 255}.${(nextIp >> 8) & 255}.${nextIp++ & 255}`;
  const clients = (count, build) =>
    Array.from({ length: count }, () => ({ ip: newIp(), requests: build() }));

  /** One page view: the page, then its assets and API calls shortly after. */
  const pageView = (at, assets, apiCalls) => {
    const page =
      random() < 0.3 ? `/search?q=${encodeURIComponent(pick(SEARCHES))}` : pick(PAGES);
    return [
      { at, path: page },
      ...Array.from({ length: assets }, (_, i) => ({
        at: at + between(0.1, 0.8),
        path: `/static/chunk-${i}.${pick(['js', 'css', 'png', 'woff2'])}`,
      })),
      ...Array.from({ length: apiCalls }, (_, i) => ({
        at: at + between(0.3, 1.2),
        path: `/api/widgets/${i}`,
      })),
    ];
  };
  const visit = (gap, assets, apiCalls) => {
    const requests = [];
    for (let at = between(0, gap[1]); at < SIMULATED_SECONDS - 2; at += between(...gap)) {
      requests.push(...pageView(at, whole(...assets), whole(...apiCalls)));
    }
    return requests;
  };
  const scrape = (perMinute) => {
    const gap = 60 / perMinute;
    let item = whole(1, 100_000);
    const requests = [];
    for (let at = between(0, gap); at < SIMULATED_SECONDS; at += gap * between(0.7, 1.3)) {
      requests.push({ at, path: `/api/products/${item++}` });
    }
    return requests;
  };
  const steady = () => visit([10, 40], [5, 15], [0, 2]);

  return [
    {
      name: 'Steady visitors',
      hostile: false,
      about: 'A page every 10 to 40 s, each with 5 to 15 assets and 0 to 2 API calls',
      clients: clients(20, steady),
    },
    {
      name: 'Bursty page loads',
      hostile: false,
      about: 'A page every 20 to 40 s, each loading 40 to 60 assets and 3 to 5 API calls at once',
      clients: clients(8, () => visit([20, 40], [40, 60], [3, 5])),
    },
    {
      name: 'API-heavy app',
      hostile: false,
      about: 'A page every 20 to 40 s, each making 10 to 20 API calls',
      clients: clients(6, () => visit([20, 40], [10, 20], [10, 20])),
    },
    {
      name: 'Shared office IP',
      hostile: false,
      about: '10 steady visitors behind each IP',
      clients: clients(2, () => Array.from({ length: 10 }, steady).flat()),
    },
    {
      name: 'Fast API scrapers',
      hostile: true,
      about: 'Browser user agent, a new product 60 times a minute',
      clients: clients(5, () => scrape(60)),
    },
    {
      name: 'Slow API scrapers',
      hostile: true,
      about: 'Browser user agent, a new product 10 times a minute, under the limit',
      clients: clients(5, () => scrape(10)),
    },
    ...probeLists.map(({ name, payloads }) => ({
      name: `SQLi probes (${name})`,
      hostile: true,
      about: 'One payload per IP, so that only the injection rules can catch it',
      clients: payloads.map((payload) => ({
        ip: newIp(),
        requests: [
          {
            at: between(0, SIMULATED_SECONDS),
            path: `${pick(PROBED_PATHS)}?id=${encodeURIComponent(payload)}`,
          },
        ],
      })),
    })),
  ].map((cohort) => ({ ...cohort, userAgent: BROWSER }));
}
