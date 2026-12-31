import { fileURLToPath } from 'node:url';
import { cloudflareTest, readD1Migrations } from '@cloudflare/vitest-plugin';
import { defineConfig } from 'vitest/config';

const path = (relative: string) => fileURLToPath(new URL(relative, import.meta.url));

export default defineConfig({
  test: {
    projects: [
      {
        // Fast checks of single modules, with in-memory stand-ins.
        resolve: {
          alias: {
            // Node doesn't have the Workers runtime module.
            'cloudflare:workers': path('./tests/unit/support/cloudflare-workers.ts'),
          },
        },
        test: { name: 'unit', include: ['tests/unit/**/*.test.ts'] },
      },
      {
        // The whole Worker in workerd, with real Durable Objects, KV and D1.
        plugins: [
          cloudflareTest(async () => ({
            wrangler: { configPath: './wrangler.toml' },
            // Workers AI only runs remotely. The tests pass in a stand-in.
            remoteBindings: false,
            miniflare: {
              bindings: {
                DASHBOARD_PASSWORD: 'integration-test-password',
                // Otherwise the tests would send attacks to the address in .dev.vars.
                ORIGIN_URL: '',
                TEST_MIGRATIONS: await readD1Migrations(path('./migrations')),
              },
            },
          })),
        ],
        test: { name: 'integration', include: ['tests/integration/**/*.test.ts'] },
      },
    ],
  },
});
