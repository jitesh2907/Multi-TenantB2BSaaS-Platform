import type { NextConfig } from 'next';
import { resolveApiRewriteDestination } from './src/lib/apiRewrite.ts';

const nextConfig: NextConfig = {
  async rewrites() {
    const apiInternalUrl = resolveApiRewriteDestination(process.env.API_INTERNAL_URL);
    if (!apiInternalUrl) {
      return [];
    }
    return [
      {
        source: '/api/:path*',
        destination: `${apiInternalUrl}/:path*`,
      },
    ];
  },
};

export default nextConfig;
