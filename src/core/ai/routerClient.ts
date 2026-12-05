import type { EffortLevel } from '@shared/schemas';
import { redactSecrets } from '@core/security/sanitizer';

const ALLOWED_REMOTE_HOSTS = new Set(['api.airouter.in']);
const ALLOWED_LOCAL_HOSTS = new Set(['127.0.0.1', 'localhost']);

export interface ToolDefinition {
  type: 'function';
  function: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
  };
}

export interface ToolCall {
  id: string;
  type: 'function';
  function: {
    name: string;
    arguments: string;
  };
}

export type LlmContentPart =
  | { type: 'text'; text: string }
  | { type: 'image_url'; image_url: { url: string } };

export type LlmMessage =
  | { role: 'system' | 'user'; content: string | LlmContentPart[] }
  | { role: 'assistant'; content: string | null; tool_calls?: ToolCall[] }
  | { role: 'tool'; tool_call_id: string; content: string };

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

export interface AgentTurnRequest {
  messages: LlmMessage[];
  tools?: ToolDefinition[];
  model: string;
  effort: EffortLevel;
  apiKey?: string;
  baseUrl?: string;
  signal?: AbortSignal;
}

export interface AgentTurnResponse {
  content: string;
  toolCalls: ToolCall[];
  model: string;
  costUsd?: number;
  finishReason?: string;
}

export type LlmChatFn = (req: AgentTurnRequest) => Promise<AgentTurnResponse>;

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
  async completeMessages(req: AgentTurnRequest): Promise<AgentTurnResponse> {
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
      messages: req.messages,
      max_tokens: req.effort === 'low' ? 1024 : req.effort === 'medium' ? 2048 : 4096,
    };
    if (req.tools && req.tools.length > 0) {
      body.tools = req.tools;
      body.tool_choice = 'auto';
    }

    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    if (apiKey) {
      headers.Authorization = `Bearer ${apiKey}`;
    }

    const timeoutSignal = AbortSignal.timeout(60_000);
    const signal = req.signal ? AbortSignal.any([timeoutSignal, req.signal]) : timeoutSignal;

    let response: Response;
    try {
      response = await fetch(endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
        redirect: 'error',
        signal,
      });
    } catch (err) {
      throw new Error(`AI request failed: ${redactSecrets(String(err))}`);
    }

    if (!response.ok) {
      const errText = redactSecrets(await response.text().catch(() => ''));
      throw new Error(`AI endpoint HTTP ${response.status}: ${errText.slice(0, 300)}`);
    }

    const json = (await response.json()) as {
      choices?: Array<{
        finish_reason?: string;
        message?: {
          content?: string | null;
          tool_calls?: Array<{
            id?: string;
            type?: string;
            function?: { name?: string; arguments?: string };
          }>;
        };
      }>;
      usage?: { total_cost?: number; cost?: number };
    };

    const choice = json.choices?.[0];
    const toolCalls: ToolCall[] = (choice?.message?.tool_calls ?? [])
      .filter((tc): tc is { id: string; type?: string; function: { name: string; arguments?: string } } =>
        Boolean(tc?.id && tc?.function?.name)
      )
      .map((tc) => ({
        id: tc.id,
        type: 'function',
        function: {
          name: tc.function.name,
          arguments: tc.function.arguments ?? '{}',
        },
      }));

    const costRaw = json.usage?.total_cost ?? json.usage?.cost;
    return {
      content: choice?.message?.content ?? '',
      toolCalls,
      model: req.model,
      costUsd: typeof costRaw === 'number' ? costRaw : undefined,
      finishReason: choice?.finish_reason,
    };
  }

  async complete(req: ChatTurnRequest): Promise<ChatTurnResponse> {
    const res = await this.completeMessages({
      model: req.model,
      effort: req.effort,
      apiKey: req.apiKey,
      baseUrl: req.baseUrl,
      messages: [
        { role: 'system', content: req.systemPrompt },
        { role: 'user', content: req.prompt },
      ],
    });
    return {
      reply: res.content,
      model: res.model,
      costUsd: res.costUsd,
    };
  }
}
