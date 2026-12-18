import { createInterface } from 'node:readline';
import { once } from 'node:events';
import { pathToFileURL } from 'node:url';
import { isRecord } from './engine/jwt.ts';
import { auditRaw } from './engine/rules.ts';

const protocols = ['2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25'];

const tools = [
  {
    name: 'audit_jwt_token',
    description:
      'Audit a compact JWT token for alg:none, jku/x5u remote key URLs, embedded JWK headers, kid traversal, missing exp/iss/aud, excessive lifetime, algorithm confusion and sensitive payload fields. Runs locally and never echoes payload values.',
    inputSchema: {
      type: 'object',
      required: ['token'],
      properties: {
        token: { type: 'string', description: 'Compact JWT (header.payload.signature)' },
        jwks: {
          description: 'Optional JWKS JSON string or object used to check HS256/RSA algorithm confusion',
          oneOf: [{ type: 'string' }, { type: 'object' }],
        },
        config: {
          description: 'Optional OIDC verifier config JSON string or object',
          oneOf: [{ type: 'string' }, { type: 'object' }],
        },
        filename: { type: 'string', default: 'token.jwt' },
      },
    },
  },
  {
    name: 'audit_jwks_config',
    description:
      'Audit a JWKS document and optional OIDC verifier config for leaked private JWK parameters, weak RSA moduli, deprecated SHA-1/none algorithms, missing use/kid and wildcard or multiple verifier algorithms. Never echoes key material.',
    inputSchema: {
      type: 'object',
      required: ['jwks'],
      properties: {
        jwks: {
          description: 'JWKS document as a JSON string or object with a keys array',
          oneOf: [{ type: 'string' }, { type: 'object' }],
        },
        config: {
          description: 'Optional OIDC verifier config JSON string or object',
          oneOf: [{ type: 'string' }, { type: 'object' }],
        },
        token: { type: 'string', description: 'Optional JWT to check against the JWKS' },
        filename: { type: 'string', default: 'jwks.json' },
      },
    },
  },
];

export function rpc(line: string): Record<string, unknown> | undefined {
  let request: unknown;
  try {
    request = JSON.parse(line);
  } catch {
    return { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } };
  }
  if (
    !isRecord(request) ||
    request.jsonrpc !== '2.0' ||
    typeof request.method !== 'string' ||
    ('id' in request && request.id !== null && !['number', 'string'].includes(typeof request.id))
  ) {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid request' } };
  }
  if (!('id' in request)) return undefined;
  const id = request.id as string | number | null;
  const base = { jsonrpc: '2.0', id };
  const error = (code: number, message: string) => ({ ...base, error: { code, message } });
  const params = isRecord(request.params) ? request.params : {};
  if (request.method === 'initialize') {
    const requested = params.protocolVersion;
    return {
      ...base,
      result: {
        protocolVersion:
          typeof requested === 'string' && protocols.includes(requested)
            ? requested
            : '2025-06-18',
        capabilities: { tools: {} },
        serverInfo: { name: 'jwtlint', version: '1.0.0' },
      },
    };
  }
  if (request.method === 'ping') return { ...base, result: {} };
  if (request.method === 'tools/list') return { ...base, result: { tools } };
  if (request.method !== 'tools/call') return error(-32601, 'Method not found');
  const args = isRecord(params.arguments) ? params.arguments : {};
  const name = params.name;
  if (name !== 'audit_jwt_token' && name !== 'audit_jwks_config')
    return error(-32602, 'Unknown tool');
  try {
    if (name === 'audit_jwt_token') {
      const tokenRaw = args.token ?? args.jwt ?? args.jwtToken ?? args.tokenString;
      if (typeof tokenRaw !== 'string' || !tokenRaw.trim() || tokenRaw.length > 1_000_000)
        return error(-32602, 'Invalid tool or arguments');
      const jwks = args.jwks ?? args.jwksDocument;
      const config = args.config ?? args.verifier ?? args.oidc;
      const filename =
        typeof args.filename === 'string' && args.filename.trim() ? args.filename.trim() : 'token.jwt';
      const output = auditRaw({
        token: tokenRaw,
        ...(jwks !== undefined ? { jwks } : {}),
        ...(config !== undefined ? { config } : {}),
        filename,
      });
      return { ...base, result: { content: [{ type: 'text', text: JSON.stringify(output) }] } };
    }
    const jwksRaw = args.jwks ?? args.keys ?? args.jwksDocument;
    if (
      jwksRaw === undefined ||
      jwksRaw === null ||
      (typeof jwksRaw !== 'string' && !Array.isArray(jwksRaw) && !isRecord(jwksRaw))
    )
      return error(-32602, 'Invalid tool or arguments');
    if (typeof jwksRaw === 'string' && (!jwksRaw.trim() || jwksRaw.length > 2_000_000))
      return error(-32602, 'Invalid tool or arguments');
    const config = args.config ?? args.verifier ?? args.oidc;
    const token = args.token ?? args.jwt;
    if (token !== undefined && (typeof token !== 'string' || !token.trim() || token.length > 1_000_000))
      return error(-32602, 'Invalid tool or arguments');
    const filename =
      typeof args.filename === 'string' && args.filename.trim() ? args.filename.trim() : 'jwks.json';
    const output = auditRaw({
      jwks: jwksRaw,
      ...(config !== undefined ? { config } : {}),
      ...(typeof token === 'string' ? { token } : {}),
      filename,
    });
    return { ...base, result: { content: [{ type: 'text', text: JSON.stringify(output) }] } };
  } catch (err) {
    return {
      ...base,
      result: {
        isError: true,
        content: [{ type: 'text', text: err instanceof Error ? err.message : 'Invalid arguments' }],
      },
    };
  }
}

export async function serveMcp(): Promise<void> {
  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of lines) {
    if (!line.trim()) continue;
    const reply = rpc(line);
    if (reply && !process.stdout.write(JSON.stringify(reply) + '\n'))
      await once(process.stdout, 'drain');
  }
}
export const mcp = serveMcp;

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await serveMcp();
