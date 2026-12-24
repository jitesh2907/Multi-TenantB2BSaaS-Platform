export function resolveApiRewriteDestination(
  raw: string | undefined,
  nodeEnv: string | undefined = process.env.NODE_ENV,
): string | null {
  const cleaned = (raw ?? '')
    .trim()
    .replace(/^['"]+|['"]+$/g, '')
    .trim()
    .replace(/\/+$/, '');

  if (!cleaned || /^<.*>$/.test(cleaned)) {
    return nodeEnv === 'production' ? null : 'http://localhost:3001';
  }

  const withScheme = /^https?:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`;
  try {
    const parsed = new URL(withScheme);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    return withScheme;
  } catch {
    return null;
  }
}
