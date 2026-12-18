# JWTLint

> Audit JWT tokens, JWKS keysets, and OIDC verifier configs in CI for alg:none and key leaks.

**Live Browser Tool, Rule Docs & Hosted Team Workspaces:** [https://jwtlint.borean.dev](https://jwtlint.borean.dev)

## Quick Start (CLI)

```bash
bun run src/cli.ts --help
```

## GitHub Action

```yaml
- uses: borean-dev/jwtlint@v1
```

## Model Context Protocol (MCP) Server

Run natively over stdio under Node (`node` via the `.mcpb` Desktop Extension in Releases) or `bun run src/mcp.ts`:

- `audit_jwt_token`
- `audit_jwks_config`

## Zero Dependencies

Pure TypeScript engine and MCP stdio server — zero runtime npm dependencies.

## License

MIT — © 2026 [Borea](https://borean.dev)
