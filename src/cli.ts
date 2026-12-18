#!/usr/bin/env bun
import { readFile, writeFile } from 'node:fs/promises';
import { basename } from 'node:path';
import { auditRaw, detectInput, rules, RULE_IDS, type Finding, type Report } from './engine/rules.ts';
import { formats, render, type Format } from './engine/export.ts';
import { serveMcp } from './mcp.ts';

const usage = `jwtlint check <token-or-jwks-or-config-file|-> [--token <jwt>] [--jwks <json|file>] [--config <json|file>] [--format text|json|markdown|sarif|annotations] [--fail-on critical|high|medium|low|none] [-o report] [--summary file.md]
jwtlint rules
jwtlint mcp`;

async function readText(path: string, label: string): Promise<string> {
  const data = await readFile(path);
  if (data.byteLength > 5_000_000) throw new Error(`${label} exceeds 5 MB`);
  return data.toString('utf8');
}

function parseFlags(args: string[]): { positional: string[]; flags: Map<string, string | true> } {
  const positional: string[] = [];
  const flags = new Map<string, string | true>();
  const valueFlags: Record<string, true> = {
    '--format': true,
    '--fail-on': true,
    '-o': true,
    '--output': true,
    '--summary': true,
    '--token': true,
    '--jwks': true,
    '--config': true,
    '--token-file': true,
    '--jwks-file': true,
    '--config-file': true,
  };
  const boolFlags: Record<string, true> = { '--help': true, '-h': true };
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--') {
      positional.push(...args.slice(i + 1));
      break;
    }
    if (arg.startsWith('-') && arg !== '-') {
      if (boolFlags[arg]) {
        flags.set(arg, true);
        continue;
      }
      if (!valueFlags[arg] || i + 1 >= args.length || flags.has(arg))
        throw new Error(usage);
      flags.set(arg, args[++i]);
      continue;
    }
    positional.push(arg);
  }
  return { positional, flags };
}

function isJsonOrToken(value: string): boolean {
  const trimmed = value.trim();
  return trimmed.startsWith('{') || trimmed.startsWith('[') || trimmed.split('.').length === 3;
}

async function valueOrFile(value: string, label: string): Promise<string> {
  if (value.startsWith('@')) return readText(value.slice(1), label);
  if (isJsonOrToken(value)) return value;
  try {
    return await readText(value, label);
  } catch {
    return value;
  }
}

const severityRank: Record<Finding['severity'], number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function failOnRank(raw: string): number {
  const key = raw.trim().toLowerCase();
  if (key === 'none' || key === 'never' || key === 'off') return Number.POSITIVE_INFINITY;
  if (key === 'critical') return 4;
  if (key === 'high') return 3;
  if (key === 'medium') return 2;
  if (key === 'low') return 1;
  if (key === 'info') return 0;
  throw new Error(`Unknown --fail-on level: ${raw}`);
}

async function main(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  if (!command || command === '--help' || command === '-h') {
    console.log(usage);
    return command ? 0 : 2;
  }
  if (command === 'mcp') {
    await serveMcp();
    return 0;
  }
  if (command === 'rules') {
    for (const id of RULE_IDS) {
      const rule = rules[id];
      console.log(`${rule.id} ${rule.severity.toUpperCase()} ${rule.title} — ${rule.summary}`);
    }
    return 0;
  }
  if (command !== 'check') throw new Error(usage);
  const { positional, flags } = parseFlags(rest);
  if (flags.has('--help') || flags.has('-h')) {
    console.log(usage);
    return 0;
  }
  if (positional.length > 1) throw new Error(usage);
  const format = (flags.get('--format') as Format | undefined) ?? 'text';
  if (!formats.includes(format)) throw new Error(`Unknown format: ${String(format)}`);
  const threshold = failOnRank((flags.get('--fail-on') as string | undefined) ?? 'low');

  let token = flags.has('--token') ? await valueOrFile(String(flags.get('--token')), 'Token') : undefined;
  let jwks: unknown = flags.has('--jwks') ? await valueOrFile(String(flags.get('--jwks')), 'JWKS') : undefined;
  let config: unknown = flags.has('--config')
    ? await valueOrFile(String(flags.get('--config')), 'Verifier config')
    : undefined;
  if (flags.has('--token-file')) token = await readText(String(flags.get('--token-file')), 'Token file');
  if (flags.has('--jwks-file')) jwks = await readText(String(flags.get('--jwks-file')), 'JWKS file');
  if (flags.has('--config-file'))
    config = await readText(String(flags.get('--config-file')), 'Verifier config file');

  let filename = 'input';
  const path = positional[0];
  if (path !== undefined) {
    const raw = path === '-' ? await new Response(Bun.stdin.stream()).text() : await readText(path, 'Input file');
    if (path !== '-') filename = basename(path);
    const detected = detectInput(raw);
    if (detected.token !== undefined && token === undefined) token = detected.token;
    if (detected.jwks !== undefined && jwks === undefined) jwks = detected.jwks;
    if (detected.config !== undefined && config === undefined) config = detected.config;
  }
  if (token === undefined && jwks === undefined && config === undefined)
    throw new Error('Expected an input file, or --token, --jwks or --config');

  const report: Report = auditRaw({
    filename: flags.has('--token-file') && path === undefined ? 'token.jwt' : filename,
    ...(token !== undefined ? { token } : {}),
    ...(jwks !== undefined ? { jwks } : {}),
    ...(config !== undefined ? { config } : {}),
  });
  const result = render(report, format);
  const outputPath = (flags.get('-o') ?? flags.get('--output')) as string | undefined;
  if (outputPath) await writeFile(outputPath, result + '\n');
  else console.log(result);
  const summaryPath = flags.get('--summary') as string | undefined;
  if (summaryPath) await writeFile(summaryPath, render(report, 'markdown') + '\n');
  if (report.errors.length) throw new Error(report.errors.join('; '));
  const failed = report.findings.some((f) => severityRank[f.severity] >= threshold);
  return failed ? 1 : 0;
}

try {
  process.exitCode = await main(process.argv.slice(2));
} catch (error) {
  console.error(
    'jwtlint:',
    error instanceof Error ? error.message.replace(/[\r\n]+/g, ' ') : 'Command failed',
  );
  process.exitCode = 2;
}
