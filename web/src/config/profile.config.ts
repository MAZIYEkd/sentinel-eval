/**
 * Centralized Author Identity & Suite Navigation Configuration.
 */

export interface SuiteProjectLink {
  id: 'kv-lab' | 'trace-diff' | 'aegis-flow' | 'prism-rag' | 'sentinel-eval';
  name: string;
  tagline: string;
  liveUrl: string;
  repoUrl: string;
  current?: boolean;
}

export const PROFILE_CONFIG = {
  displayName: 'MA ZIYE',
  authorName: 'MA ZIYE',
  githubHandle: 'MAZIYEkd',
  alternateHandle: 'bbchanchannel',
  secondaryHandle: 'bbchanchannel',
  affiliation: 'M.S. Student @ Kyushu University',
  portfolioHubUrl: 'https://maziyekd.github.io/',
  githubProfileUrl: 'https://github.com/MAZIYEkd',
  repoUrl: 'https://github.com/MAZIYEkd/sentinel-eval',
  liveDemoUrl: 'https://maziyekd.github.io/sentinel-eval/',
  version: 'v1.0.0',
  suiteProjects: [
    {
      id: 'kv-lab',
      name: 'kv-lab',
      tagline: 'KV Cache & Attention Memory Lab',
      liveUrl: 'https://maziyekd.github.io/kv-lab/',
      repoUrl: 'https://github.com/MAZIYEkd/kv-lab',
    },
    {
      id: 'trace-diff',
      name: 'trace-diff',
      tagline: 'Execution Trace Diff Inspector',
      liveUrl: 'https://maziyekd.github.io/trace-diff/',
      repoUrl: 'https://github.com/MAZIYEkd/trace-diff',
    },
    {
      id: 'aegis-flow',
      name: 'aegis-flow',
      tagline: 'Fault-Tolerant Multi-Agent Orchestrator',
      liveUrl: 'https://maziyekd.github.io/aegis-flow/',
      repoUrl: 'https://github.com/MAZIYEkd/aegis-flow',
    },
    {
      id: 'prism-rag',
      name: 'prism-rag',
      tagline: 'Hybrid Graph-Vector Retrieval Studio',
      liveUrl: 'https://maziyekd.github.io/prism-rag/',
      repoUrl: 'https://github.com/MAZIYEkd/prism-rag',
    },
    {
      id: 'sentinel-eval',
      name: 'sentinel-eval',
      tagline: 'Deterministic LLM Guardrail Firewall & Regression Harness',
      liveUrl: 'https://maziyekd.github.io/sentinel-eval/',
      repoUrl: 'https://github.com/MAZIYEkd/sentinel-eval',
      current: true,
    },
  ] as SuiteProjectLink[],
} as const;
