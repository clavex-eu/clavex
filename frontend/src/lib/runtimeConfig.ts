/** Public, operator-controlled configuration. Never populate this with secrets. */
declare global {
  interface Window { __CLAVEX_RUNTIME_CONFIG__?: { apiOrigin?: string } }
}

export function apiOrigin(): string {
  const value = window.__CLAVEX_RUNTIME_CONFIG__?.apiOrigin ?? ''
  if (value === '') return '' // Relative URLs follow the current installation.
  const url = new URL(value)
  if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password ||
      url.search || url.hash || url.pathname !== '/' ||
      (window.location.protocol === 'https:' && url.protocol !== 'https:')) {
    throw new Error('Invalid Clavex API origin')
  }
  return url.origin
}
