export interface PluralForms {
  one: string;
  other: string;
}

export interface ErrorTemplate {
  what: string;
  why: string;
  fix: string;
}

export const MESSAGE_CATALOG = {
  cli: {
    tagline: 'Karo — Autonomous AppSec, Scope-Locked Browser & Patch Verification CLI',
    trustBannerHeader: 'Pre-Egress Authorization & Safety Boundaries',
    trustBannerScope: 'Resolved scope: {targets}',
    trustBannerDeny: 'Explicit deny: {denied}',
    trustBannerBudget: 'Central budgets: assertionTimeout={assertionMs}ms, bypassMax={bypassMax}, secretConcurrency={secretConc}',
    trustBannerKillSwitch: 'Kill switch: press Ctrl+C (SIGINT) or abort via signal to checkpoint and halt immediately (exit 5).',
    zeroConfigNotice: 'No .karo/karo.scope.json found; running safe offline repository scan with zero-config defaults.',
    explainTitle: 'Finding Explanation: {id}',
    explainFiredWhy: 'Why it fired',
    explainMatcherEvidence: 'What deterministic matchers & assertions observed',
    explainRedactedTranscript: 'Redacted request / PoC transcript',
    explainReproduce: 'How to reproduce locally (copy-pasteable)',
    explainFixGuidance: 'What a fix and permanent regression look like',
    doctorOk: 'All required local capabilities passed.',
    doctorHasIssues: 'One or more diagnostics need attention. Apply the remediation commands below.',
    wizardIntro: 'Guided Karo Onboarding Wizard — each step explains what runs and why before execution.',
    examplesHeader: 'Quick Examples (copy-pasteable):',
  },
  plurals: {
    findingsCount: {
      one: '{count} finding',
      other: '{count} findings',
    },
    variantsCount: {
      one: '{count} bypass variant',
      other: '{count} bypass variants',
    },
    secretsCount: {
      one: '{count} secret candidate',
      other: '{count} secret candidates',
    },
    checksCount: {
      one: '{count} check',
      other: '{count} checks',
    },
  } satisfies Record<string, PluralForms>,
  errors: {
    missingFindingId: {
      what: 'No finding with ID "{id}" exists in this workspace.',
      why: 'The SQLite findings store does not contain a record matching "{id}".',
      fix: 'Run "karo findings" to list valid IDs, then retry "karo explain <finding-id>".',
    },
    missingCommandArg: {
      what: 'Missing required argument for "{command}".',
      why: 'The command cannot infer a target or resource identifier cleanly without explicit input.',
      fix: 'Run "karo {command} --help" for exact syntax and copy-pasteable examples.',
    },
    missingConfirm: {
      what: 'Refused active probe for "{command}" without explicit confirmation.',
      why: 'Karo blocks active network probing or verification unless "--confirm" is explicitly passed.',
      fix: '{retryCommand}',
    },
  } satisfies Record<string, ErrorTemplate>,
} as const;

const PLURAL_RULES = new Intl.PluralRules('en-US');

export function formatMessage(template: string, params: Record<string, string | number> = {}): string {
  let rendered = template;
  for (const [key, value] of Object.entries(params)) {
    const token = `{${key}}`;
    rendered = rendered.split(token).join(String(value));
  }
  return rendered;
}

export function formatPlural(forms: PluralForms, count: number): string {
  const category = PLURAL_RULES.select(count);
  const template = category === 'one' ? forms.one : forms.other;
  return formatMessage(template, { count });
}
