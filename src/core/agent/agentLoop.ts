import type { AgentStepTrace, EffortLevel, FindingItem } from '@shared/schemas';
import type { LlmChatFn, LlmMessage } from '@core/ai/routerClient';
import { wrapUntrustedPayload } from '@core/security/sanitizer';
import { executeScopedTool, getActiveKaroTools, type ToolExecutionContext } from './toolRegistry';

export interface AgentLoopInput {
  prompt: string;
  systemPrompt: string;
  model: string;
  effort: EffortLevel;
  apiKey?: string;
  untrustedContext?: { source: string; body: string };
  onStep?: (step: AgentStepTrace) => void;
  signal?: AbortSignal;
  maxRoundsOverride?: number;
}

export interface AgentLoopOutput {
  reply: string;
  model: string;
  costUsd?: number;
  steps: AgentStepTrace[];
  findingsAdded: FindingItem[];
}

function resolveMaxRounds(effort: EffortLevel, override?: number): number {
  if (override && override >= 1) return override;
  if (effort === 'low') return 4;
  if (effort === 'high') return 12;
  return 8;
}

export async function runAgentLoop(
  deps: { chatTurn: LlmChatFn; toolCtx: ToolExecutionContext },
  input: AgentLoopInput
): Promise<AgentLoopOutput> {
  const maxRounds = resolveMaxRounds(input.effort, input.maxRoundsOverride);
  const initialUserContent = input.untrustedContext
    ? `${input.prompt}\n\n${wrapUntrustedPayload(input.untrustedContext.source, input.untrustedContext.body)}`
    : input.prompt;

  const messages: LlmMessage[] = [
    { role: 'system', content: input.systemPrompt },
    { role: 'user', content: initialUserContent },
  ];

  const steps: AgentStepTrace[] = [];
  const findingsAdded: FindingItem[] = [];
  let costSum = 0;
  let hasCost = false;
  let stepCounter = 0;

  const activeTools = getActiveKaroTools(deps.toolCtx.browserCapability, {
    scannerMode: deps.toolCtx.scannerMode,
  });

  for (let round = 1; round <= maxRounds; round++) {
    if (input.signal?.aborted) {
      throw new Error('Agent execution stopped by operator.');
    }

    const turn = await deps.chatTurn({
      messages,
      tools: activeTools,
      model: input.model,
      effort: input.effort,
      apiKey: input.apiKey,
      signal: input.signal,
    });

    if (typeof turn.costUsd === 'number') {
      costSum += turn.costUsd;
      hasCost = true;
    }

    if (turn.toolCalls.length === 0) {
      return {
        reply: turn.content,
        model: turn.model,
        costUsd: hasCost ? costSum : undefined,
        steps,
        findingsAdded,
      };
    }

    messages.push({
      role: 'assistant',
      content: turn.content || null,
      tool_calls: turn.toolCalls,
    });

    const pendingImages: Array<{ mimeType: 'image/jpeg' | 'image/png'; base64: string }> = [];

    for (const tc of turn.toolCalls) {
      if (input.signal?.aborted) {
        throw new Error('Agent execution stopped by operator.');
      }

      stepCounter += 1;
      const stepId = `step-${Date.now()}-${stepCounter}`;
      const startTrace: AgentStepTrace = {
        id: stepId,
        step: stepCounter,
        tool: tc.function.name,
        target: tc.function.name,
        status: 'running',
        summary: 'Executing scoped tool...',
        timestamp: new Date().toISOString(),
      };
      input.onStep?.(startTrace);

      const outcome = await executeScopedTool(deps.toolCtx, tc.function.name, tc.function.arguments);
      if (outcome.findingAdded) {
        findingsAdded.push(outcome.findingAdded);
      }
      if (outcome.imageAttachment) {
        pendingImages.push(outcome.imageAttachment);
      }

      const finalTrace: AgentStepTrace = {
        id: stepId,
        step: stepCounter,
        tool: tc.function.name,
        target: outcome.target,
        status: outcome.blocked ? 'blocked' : outcome.ok ? 'ok' : 'error',
        summary: outcome.summary,
        timestamp: new Date().toISOString(),
      };
      steps.push(finalTrace);
      input.onStep?.(finalTrace);

      messages.push({
        role: 'tool',
        tool_call_id: tc.id,
        content: outcome.output,
      });
    }

    if (pendingImages.length > 0) {
      messages.push({
        role: 'user',
        content: [
          { type: 'text', text: 'Attached secret-masked screenshot frame(s) from the scoped browser:' },
          ...pendingImages.map((img) => ({
            type: 'image_url' as const,
            image_url: { url: `data:${img.mimeType};base64,${img.base64}` },
          })),
        ],
      });
    }
  }

  // Max rounds reached: ask once more without tools so the model summarizes findings & state cleanly.
  messages.push({
    role: 'user',
    content: 'Tool iteration limit reached. Summarize verified findings, blocked actions, and next verification steps concisely without calling tools.',
  });
  const finalTurn = await deps.chatTurn({
    messages,
    model: input.model,
    effort: 'low',
    apiKey: input.apiKey,
    signal: input.signal,
  });
  if (typeof finalTurn.costUsd === 'number') {
    costSum += finalTurn.costUsd;
    hasCost = true;
  }

  return {
    reply: finalTurn.content || `Completed ${steps.length} scoped tool step(s).`,
    model: finalTurn.model,
    costUsd: hasCost ? costSum : undefined,
    steps,
    findingsAdded,
  };
}
