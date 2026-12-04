import type { EffortLevel } from '@shared/schemas';
import { redactSecrets } from '@core/security/sanitizer';

const ALLOWED_REMOTE_HOSTS = new Set(['api.airouter.in']);
const ALLOWED_LOCAL_HOSTS = new Set(['127.0.0.1', 'localhost']);

export interface ChatTurnRequest {
  prompt: string;
  systemPrompt: string;
  model: string;
  effort: EffortLevel;
  apiKey?: string;
  baseUrl?: string;
}

export interface ChatTurnResponse {
  reply: string;
  model: string;
  costUsd?: number;
}

function validateEndpoint(baseUrl: string): URL {
  const parsed = new URL(baseUrl);
  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol === 'https:' && ALLOWED_REMOTE_HOSTS.has(host)) {
    return parsed;
  }
  if (parsed.protocol === 'http:' && ALLOWED_LOCAL_HOSTS.has(host)) {
    return parsed;
  }
  throw new Error(`Blocked non-allowlisted AI endpoint host: ${host}`);
}

export class RouterClient {
  async complete(req: ChatTurnRequest): Promise<ChatTurnResponse> {
    const isOllama = req.model.startsWith('ollama/');
    const resolvedBase = req.baseUrl ?? (isOllama ? 'http://127.0.0.1:11434/v1' : 'https://api.airouter.in/v1');
    const url = validateEndpoint(resolvedBase);
    const modelName = isOllama ? req.model.slice('ollama/'.length) : req.model;
    const apiKey = req.apiKey ?? process.env.AIROUTER_API_KEY ?? '';

    if (!isOllama && !apiKey) {
      throw new Error('Missing AIROUTER_API_KEY (set via env var or Desktop KeyVault), or switch to a local ollama/* model.');
    }

    const endpoint = `${url.toString().replace(/\/+$/, '')}/chat/completions`;
    const body: Record<string, unknown> = {
      model: modelName,
      messages: [
        { role: 'system', content: req.systemPrompt },
        { role: 'user', content: req.prompt },
      ],
      max_tokens: req.effort === 'low' ? 700 : req.effort === 'medium' ? 1600 : 3200,
    };

    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    if (apiKey) {
      headers.Authorization = `Bearer ${apiKey}`;
    }

    let response: Response;
    try {
      response = await fetch(endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
        redirect: 'error',
        signal: AbortSignal.timeout(45_000),
      });
    } catch (err) {
      throw new Error(`AI request failed: ${redactSecrets(String(err))}`);
    }

    if (!response.ok) {
      const errText = redactSecrets(await response.text().catch(() => ''));
      throw new Error(`AI endpoint HTTP ${response.status}: ${errText.slice(0, 300)}`);
    }

    const json = (await response.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
      usage?: { total_cost?: number };
    };
    const reply = json.choices?.[0]?.message?.content ?? '';
    return {
      reply,
      model: req.model,
      costUsd: typeof json.usage?.total_cost === 'number' ? json.usage.total_cost : undefined,
    };
  }
}
