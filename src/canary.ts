import { decodings } from './request-text';

/** Paths that nobody has a good reason to open, each including its subpaths. */
const CANARY_PATHS = [
  '/admin',
  '/admin.php',
  '/administrator',
  '/.env',
  '/wp-login.php',
  '/api/v1/debug',
  '/api/v1/users/dump',
];

/** Matches whole segments, whatever the case, encoding or extra slashes. */
export function isCanaryPath(pathname: string): boolean {
  return decodings(pathname).some((form) => {
    const path = form
      .toLowerCase()
      .replace(/;[^/]*/g, '') // Path parameters: /admin;x=1
      .replace(/\/(?:\.?\/)+/g, '/');
    return (
      CANARY_PATHS.some((canary) => path === canary || path.startsWith(`${canary}/`)) ||
      /^\/\.env[.~_-]/.test(path) // Backups, such as /.env.local and /.env_old
    );
  });
}
