import crypto from 'node:crypto';
import { SarifLogSchema, type SarifLog } from '@core/config/schemaContracts';
import { redactSecrets, redactUrl } from '@core/security/sanitizer';
import { KaroError } from '@errors/codes';
import { FindingItemSchema, type FindingItem } from '@shared/schemas';

const SARIF_SCHEMA_URI = 'https://json.schemastore.org/sarif-2.1.0.json';
const KARO_INFO_URI = 'https://github.com/GrooveXlabs/karo';
const KARO_RULE_DOCS_BASE = 'https://github.com/GrooveXlabs/karo/blob/main/docs/rules';
const RULE_HASH_LEN = 8;
const IMPORT_ID_LEN = 12;
const MAX_IMPORT_TITLE_LEN = 200;

export interface ExportSarifInput {
  findings: FindingItem[];
  toolVersion: string;
  baselineFindings?: FindingItem[];
}

function sha256(input: string): string {
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

function severityToSarifLevel(sev: FindingItem['severity']): 'error' | 'warning' | 'note' {
  if (sev === 'CRIT' || sev === 'HIGH') {
    return 'error';
  }
  if (sev === 'MED') {
    return 'warning';
  }
  return 'note';
}

function sarifLevelToSeverity(level: 'error' | 'warning' | 'note' | 'none'): FindingItem['severity'] {
  if (level === 'error') {
    return 'HIGH';
  }
  if (level === 'warning') {
    return 'MED';
  }
  if (level === 'none') {
    return 'INFO';
  }
  return 'LOW';
}

function buildRuleId(finding: FindingItem): string {
  const category = finding.title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, RULE_HASH_LEN * 2);
  return `karo-${category || 'finding'}`;
}

function computePartialFingerprint(finding: FindingItem): string {
  return sha256(`${finding.id}|${finding.severity}|${redactUrl(finding.target)}`).slice(0, RULE_HASH_LEN * 2);
}

function resolveBaselineState(
  finding: FindingItem,
  baselineById: Map<string, FindingItem>
): 'new' | 'unchanged' | 'updated' {
  if (baselineById.size === 0) {
    return 'new';
  }
  const prior = baselineById.get(finding.id);
  if (!prior) {
    return 'new';
  }
  const sameStatus = prior.verificationStatus === finding.verificationStatus;
  const sameSeverity = prior.severity === finding.severity;
  return sameStatus && sameSeverity ? 'unchanged' : 'updated';
}

function sanitizeArtifactUri(target: string): string {
  const clean = redactSecrets(redactUrl(target.trim()));
  if (!clean) {
    return 'workspace://unknown';
  }
  return clean;
}

export function exportFindingsToSarif(input: ExportSarifInput): SarifLog {
  const baselineById = new Map<string, FindingItem>();
  for (const base of input.baselineFindings ?? []) {
    baselineById.set(base.id, base);
  }

  const sortedFindings = [...input.findings].sort((a, b) => a.id.localeCompare(b.id));
  const ruleMap = new Map<string, { id: string; name: string; shortDescription: { text: string }; helpUri: string; properties: Record<string, unknown> }>();
  const results = [];

  for (const finding of sortedFindings) {
    const ruleId = buildRuleId(finding);
    if (!ruleMap.has(ruleId)) {
      ruleMap.set(ruleId, {
        id: ruleId,
        name: redactSecrets(finding.title),
        shortDescription: { text: redactSecrets(finding.description ?? finding.title) },
        helpUri: `${KARO_RULE_DOCS_BASE}/${ruleId}.md`,
        properties: {
          tags: ['security', 'karo', finding.severity.toLowerCase()],
        },
      });
    }

    const cleanTarget = sanitizeArtifactUri(finding.target);
    const cleanCommand = redactSecrets(redactUrl(finding.pocCommand));
    const fingerprint = computePartialFingerprint(finding);

    results.push({
      ruleId,
      level: severityToSarifLevel(finding.severity),
      message: {
        text: redactSecrets(`${finding.title} [status=${finding.verificationStatus ?? 'open'}] on ${cleanTarget}`),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: cleanTarget },
            region: { startLine: 1 },
          },
        },
      ],
      codeFlows: [
        {
          threadFlows: [
            {
              locations: [
                {
                  location: {
                    physicalLocation: {
                      artifactLocation: { uri: cleanTarget },
                      region: { startLine: 1 },
                    },
                    message: { text: `PoC vector: ${cleanCommand}` },
                  },
                },
              ],
            },
          ],
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: fingerprint,
      },
      baselineState: resolveBaselineState(finding, baselineById),
      properties: {
        karoFindingId: finding.id,
        severity: finding.severity,
        verificationStatus: finding.verificationStatus ?? 'open',
        pocVerified: finding.pocVerified,
      },
    });
  }

  const rawLog = {
    $schema: SARIF_SCHEMA_URI,
    version: '2.1.0' as const,
    runs: [
      {
        tool: {
          driver: {
            name: 'Karo',
            version: input.toolVersion,
            informationUri: KARO_INFO_URI,
            rules: Array.from(ruleMap.values()).sort((a, b) => a.id.localeCompare(b.id)),
          },
        },
        results,
      },
    ],
  };

  return SarifLogSchema.parse(rawLog);
}

export function importSarifToFindings(rawSarif: unknown): FindingItem[] {
  const parsedResult = SarifLogSchema.safeParse(rawSarif);
  if (!parsedResult.success) {
    throw new KaroError({
      code: 'KARO_CONFIG_INVALID_SARIF',
      errorClass: 'config',
      what: 'Input SARIF document failed schema validation.',
      why: parsedResult.error.issues.map((i) => `${i.path.join('.') || 'root'}: ${i.message}`).join('; '),
      fix: 'Validate the SARIF 2.1.0 JSON against schemas/karo-sarif-2.1.0.schema.json and retry.',
    });
  }

  const findings: FindingItem[] = [];
  const seenIds = new Set<string>();

  for (const run of parsedResult.data.runs) {
    const toolName = run.tool.driver.name;
    for (const res of run.results) {
      const targetUri = res.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? 'workspace://sarif';
      const cleanTarget = sanitizeArtifactUri(targetUri);
      const cleanMessage = redactSecrets(res.message.text);
      const explicitId = typeof res.properties?.karoFindingId === 'string' ? res.properties.karoFindingId : undefined;
      const derivedId = explicitId || `sarif-${sha256(`${toolName}|${res.ruleId}|${cleanTarget}|${cleanMessage}`).slice(0, IMPORT_ID_LEN)}`;

      if (seenIds.has(derivedId)) {
        continue;
      }
      seenIds.add(derivedId);

      const candidate = FindingItemSchema.parse({
        id: derivedId,
        severity: sarifLevelToSeverity(res.level),
        title: cleanMessage.slice(0, MAX_IMPORT_TITLE_LEN),
        target: cleanTarget,
        description: `Imported from SARIF (${toolName} / ${res.ruleId}): ${cleanMessage}`,
        pocCommand: `karo explain ${derivedId}`,
        pocVerified: false,
        testStatus: 'pending',
        verificationStatus: 'open',
        verificationHistory: [],
      });
      findings.push(candidate);
    }
  }

  return findings;
}
