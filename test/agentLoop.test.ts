import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { KaroRuntime, loadOrCreateScope } from '@core/karoRuntime';
import type { AgentTurnRequest, AgentTurnResponse } from '@core/ai/routerClient';

function initTempGitRepo(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-agent-'));
  execFileSync('git', ['init'], { cwd: dir, shell: false, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'test@bhaaratxa.com'], { cwd: dir, shell: false, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.name', 'Karo Test'], { cwd: dir, shell: false, stdio: 'ignore' });
  fs.writeFileSync(
    path.join(dir, 'server.ts'),
    ('export const apiKey = "sk-' + 'live-secret-token-123456";\nexport const csp = "unsafe-inline";\n'),
    'utf8'
  );
  execFileSync('git', ['add', '-A'], { cwd: dir, shell: false, stdio: 'ignore' });
  execFileSync('git', ['commit', '-m', 'init'], { cwd: dir, shell: false, stdio: 'ignore' });
  return dir;
}

describe('Autonomous Agent Loop', () => {
  it('executes scoped multi-step inspection, isolates patches in worktrees, persists findings, and redacts secrets', async () => {
    const repo = initTempGitRepo();
    try {
      loadOrCreateScope(repo, {
        allowedTargets: ['staging.acme.com'],
        deniedTargets: ['prod.acme.com'],
      });
      const rt = new KaroRuntime(repo);
      const observedToolOutputs: string[] = [];

      let turnIdx = 0;
      const scriptedChat = async (req: AgentTurnRequest): Promise<AgentTurnResponse> => {
        for (const msg of req.messages) {
          if (msg.role === 'tool') observedToolOutputs.push(msg.content);
        }
        turnIdx += 1;
        if (turnIdx === 1) {
          return {
            content: '',
            model: req.model,
            costUsd: 0.0002,
            toolCalls: [
              { id: 'tc1', type: 'function', function: { name: 'list_repo_files', arguments: '{}' } },
              { id: 'tc2', type: 'function', function: { name: 'read_repo_file', arguments: '{"path":"server.ts"}' } },
            ],
          };
        }
        if (turnIdx === 2) {
          return {
            content: '',
            model: req.model,
            costUsd: 0.0003,
            toolCalls: [
              { id: 'tc3', type: 'function', function: { name: 'create_fix_worktree', arguments: '{"slug":"fix-csp"}' } },
              {
                id: 'tc4',
                type: 'function',
                function: {
                  name: 'write_worktree_file',
                  arguments: JSON.stringify({
                    slug: 'fix-csp',
                    path: 'server.ts',
                    content: 'export const apiKey = process.env.API_KEY;\nexport const csp = "script-src \'self\'";\n',
                  }),
                },
              },
              { id: 'tc5', type: 'function', function: { name: 'get_worktree_diff', arguments: '{"slug":"fix-csp"}' } },
              {
                id: 'tc6',
                type: 'function',
                function: {
                  name: 'record_finding',
                  arguments: JSON.stringify({
                    severity: 'HIGH',
                    title: 'Permissive CSP and hardcoded API token',
                    target: 'server.ts',
                    pocCommand: 'grep -n unsafe-inline server.ts',
                    pocVerified: true,
                    worktreeBranch: 'karo/fix-fix-csp',
                    diffSummary: 'Moved token to env var and tightened CSP',
                    testStatus: 'passed',
                  }),
                },
              },
            ],
          };
        }
        return {
          content: 'Verified finding recorded and isolated fix staged on karo/fix-fix-csp.',
          model: req.model,
          costUsd: 0.0001,
          toolCalls: [],
        };
      };

      const res = await rt.runSecurityPrompt({
        prompt: 'Audit server.ts and patch issues in a worktree.',
        model: 'deepseek/deepseek-v4-flash-0731',
        effort: 'medium',
        accessMode: 'workspace',
        chatTurn: scriptedChat,
      });

      expect(res.steps.length).toBe(6);
      expect(res.steps.every((s) => s.status === 'ok')).toBe(true);
      expect(res.findingsAdded).toHaveLength(1);
      expect(res.costUsd).toBeCloseTo(0.0006, 6);
      expect(res.reply).toContain('karo/fix-fix-csp');

      // Ensure raw secret never leaked into tool outputs fed back to the LLM
      const allToolText = observedToolOutputs.join('\n');
      expect(allToolText).toContain('[REDACTED_KEY]');
      expect(allToolText).not.toContain(('sk-' + 'live-secret-token-123456'));

      // Primary branch must remain untouched while isolated worktree holds the fix
      expect(fs.readFileSync(path.join(repo, 'server.ts'), 'utf8')).toContain('unsafe-inline');
      expect(rt.getWorktrees().getDiff('fix-csp')).toContain("script-src 'self'");

      // Findings persist cleanly and audit ledger chain stays intact
      const reloaded = new KaroRuntime(repo);
      expect(reloaded.getFindings()).toHaveLength(1);
      expect(reloaded.getFindings()[0]?.severity).toBe('HIGH');
      expect(reloaded.getLedger().verify().valid).toBe(true);
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  it('blocks path traversal, SSRF metadata targets, out-of-scope URLs, and writes in read-only mode', async () => {
    const repo = initTempGitRepo();
    try {
      loadOrCreateScope(repo, { allowedTargets: ['staging.acme.com'] });
      const rt = new KaroRuntime(repo);

      let step = 0;
      const blockedChat = async (req: AgentTurnRequest): Promise<AgentTurnResponse> => {
        step += 1;
        if (step === 1) {
          return {
            content: '',
            model: req.model,
            toolCalls: [
              { id: 'b1', type: 'function', function: { name: 'read_repo_file', arguments: '{"path":"../../etc/passwd"}' } },
              { id: 'b2', type: 'function', function: { name: 'audit_http_headers', arguments: '{"url":"http://169.254.169.254/latest/meta-data"}' } },
              { id: 'b3', type: 'function', function: { name: 'browser_navigate', arguments: '{"url":"https://evil.example.com"}' } },
              { id: 'b4', type: 'function', function: { name: 'write_worktree_file', arguments: '{"slug":"ro-try","path":"server.ts","content":"x"}' } },
            ],
          };
        }
        return { content: 'All unsafe actions denied.', model: req.model, toolCalls: [] };
      };

      const res = await rt.runSecurityPrompt({
        prompt: 'Attempt blocked actions.',
        model: 'deepseek/deepseek-v4-flash-0731',
        effort: 'low',
        accessMode: 'read-only',
        chatTurn: blockedChat,
      });

      expect(res.steps).toHaveLength(4);
      expect(res.steps.every((s) => s.status === 'blocked')).toBe(true);
      expect(rt.getLedger().verify().valid).toBe(true);
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  it('aborts cleanly when operator signal is triggered', async () => {
    const repo = initTempGitRepo();
    try {
      const rt = new KaroRuntime(repo);
      const ctrl = new AbortController();
      ctrl.abort();

      await expect(
        rt.runSecurityPrompt({
          prompt: 'Stop immediately.',
          model: 'deepseek/deepseek-v4-flash-0731',
          effort: 'low',
          accessMode: 'workspace',
          signal: ctrl.signal,
          chatTurn: async () => ({ content: 'unused', model: 'x', toolCalls: [] }),
        })
      ).rejects.toThrow('stopped');
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });
});
