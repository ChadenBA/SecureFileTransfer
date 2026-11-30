// Browser calls go to /api/* on the frontend, which proxies to the backend.
// BACKEND_URL is resolved at build time (docker build arg) - default matches the
// compose / k8s service name.
const BACKEND_URL = process.env.BACKEND_URL || 'http://backend:8000';

/** @type {import('next').NextConfig} */
module.exports = {
  output: 'standalone',
  poweredByHeader: false,
  reactStrictMode: true,
  async rewrites() {
    return [{ source: '/api/:path*', destination: `${BACKEND_URL}/:path*` }];
  },
  async headers() {
    return [{
      source: '/:path*',
      headers: [
        { key: 'X-Content-Type-Options', value: 'nosniff' },
        { key: 'X-Frame-Options', value: 'DENY' },
        { key: 'Referrer-Policy', value: 'no-referrer' },
      ],
    }];
  },
};
