import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { FindingItemSchema, ScopeConfigSchema } from '@shared/schemas';

export const SarifLocationSchema = z.object({
  physicalLocation: z.object({
    artifactLocation: z.object({
      uri: z.string().min(1),
    }),
    region: z
      .object({
        startLine: z.number().int().positive().optional(),
        startColumn: z.number().int().positive().optional(),
      })
      .optional(),
  }),
});

export const SarifCodeFlowSchema = z.object({
  threadFlows: z.array(
    z.object({
      locations: z.array(
        z.object({
          location: SarifLocationSchema.extend({
            message: z.object({ text: z.string() }).optional(),
          }),
        })
      ),
    })
  ),
});

export const SarifResultSchema = z.object({
  ruleId: z.string().min(1),
  level: z.enum(['error', 'warning', 'note', 'none']),
  message: z.object({
    text: z.string(),
  }),
  locations: z.array(SarifLocationSchema).optional(),
  codeFlows: z.array(SarifCodeFlowSchema).optional(),
  partialFingerprints: z.record(z.string(), z.string()).optional(),
  baselineState: z.enum(['new', 'unchanged', 'updated', 'absent']).optional(),
  properties: z.record(z.string(), z.unknown()).optional(),
});

export const SarifRuleSchema = z.object({
  id: z.string().min(1),
  name: z.string().optional(),
  shortDescription: z.object({ text: z.string() }).optional(),
  helpUri: z.string().url().optional(),
  properties: z.record(z.string(), z.unknown()).optional(),
});

export const SarifLogSchema = z.object({
  $schema: z.string().min(1),
  version: z.literal('2.1.0'),
  runs: z
    .array(
      z.object({
        tool: z.object({
          driver: z.object({
            name: z.string().min(1),
            version: z.string().optional(),
            informationUri: z.string().url().optional(),
            rules: z.array(SarifRuleSchema).optional(),
          }),
        }),
        results: z.array(SarifResultSchema),
      })
    )
    .min(1),
});
export type SarifLog = z.infer<typeof SarifLogSchema>;

export const FindingsListV2Schema = z.array(FindingItemSchema);

export interface SchemaContractSpec {
  id: string;
  filename: string;
  title: string;
  schema: z.ZodTypeAny;
}

export interface SchemaContractArtifact {
  id: string;
  filename: string;
  jsonSchema: Record<string, unknown>;
  serialized: string;
}

export function getSchemaContractSpecs(): SchemaContractSpec[] {
  return [
    {
      id: 'https://karo.bhaaratxa.com/schemas/karo-scope-v2.schema.json',
      filename: 'karo-scope-v2.schema.json',
      title: 'Karo Scope Configuration v2',
      schema: ScopeConfigSchema,
    },
    {
      id: 'https://karo.bhaaratxa.com/schemas/karo-findings-v2.schema.json',
      filename: 'karo-findings-v2.schema.json',
      title: 'Karo Findings Snapshot v2',
      schema: FindingsListV2Schema,
    },
    {
      id: 'https://karo.bhaaratxa.com/schemas/karo-sarif-2.1.0.schema.json',
      filename: 'karo-sarif-2.1.0.schema.json',
      title: 'Karo SARIF 2.1.0 Interop Contract',
      schema: SarifLogSchema,
    },
  ];
}

export function buildSchemaContractArtifacts(): SchemaContractArtifact[] {
  return getSchemaContractSpecs().map((spec) => {
    const raw = z.toJSONSchema(spec.schema, { unrepresentable: 'any' }) as Record<string, unknown>;
    const jsonSchema: Record<string, unknown> = {
      $id: spec.id,
      title: spec.title,
      ...raw,
    };
    return {
      id: spec.id,
      filename: spec.filename,
      jsonSchema,
      serialized: `${JSON.stringify(jsonSchema, null, 2)}\n`,
    };
  });
}

export function emitSchemaContracts(schemasDir: string): string[] {
  fs.mkdirSync(schemasDir, { recursive: true });
  const written: string[] = [];
  for (const artifact of buildSchemaContractArtifacts()) {
    const outPath = path.join(schemasDir, artifact.filename);
    fs.writeFileSync(outPath, artifact.serialized, 'utf8');
    written.push(outPath);
  }
  return written;
}

export function verifySchemaContracts(schemasDir: string): { valid: boolean; diffs: string[] } {
  const diffs: string[] = [];
  for (const artifact of buildSchemaContractArtifacts()) {
    const filePath = path.join(schemasDir, artifact.filename);
    if (!fs.existsSync(filePath)) {
      diffs.push(`Missing schema file: ${artifact.filename}`);
      continue;
    }
    const existing = fs.readFileSync(filePath, 'utf8').replace(/\r\n/g, '\n');
    if (existing !== artifact.serialized) {
      diffs.push(`Schema drift detected in ${artifact.filename}`);
    }
  }
  return { valid: diffs.length === 0, diffs };
}

function runCli(): void {
  const args = process.argv.slice(2);
  const schemasDir = path.resolve(process.cwd(), 'schemas');
  if (args.includes('--write')) {
    const written = emitSchemaContracts(schemasDir);
    console.log(`Generated ${written.length} schema contract(s).`);
    return;
  }
  const missingAny = buildSchemaContractArtifacts().some(
    (artifact) => !fs.existsSync(path.join(schemasDir, artifact.filename))
  );
  if (missingAny && !args.includes('--check')) {
    const written = emitSchemaContracts(schemasDir);
    console.log(`Initialized ${written.length} schema contract(s).`);
    return;
  }
  const check = verifySchemaContracts(schemasDir);
  if (!check.valid) {
    console.error(check.diffs.join('\n'));
    process.exitCode = 1;
    return;
  }
  console.log(`Verified ${getSchemaContractSpecs().length} schema contracts with 0 drift.`);
}

const resolvedMetaPath = fileURLToPath(import.meta.url);
const isEntrypoint =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === resolvedMetaPath &&
  resolvedMetaPath.replace(/\\/g, '/').endsWith('/src/core/config/schemaContracts.ts');
if (isEntrypoint) {
  runCli();
}
