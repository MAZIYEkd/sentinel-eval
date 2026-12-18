/**
 * Centralized Author Identity & Flagship Suite Configuration.
 * Updating any handle, affiliation, or URL here propagates across the entire UI.
 */

export interface SuiteProjectLink {
  id: 'aegis-flow' | 'prism-rag' | 'sentinel-eval';
  name: string;
  tagline: string;
  liveUrl: string;
  repoUrl: string;
  current?: boolean;
}

export const PROFILE_CONFIG = {
  authorName: 'MA ZIYE',
  githubHandle: 'MAZIYEkd',
  secondaryHandle: 'bbchanchannel',
  affiliation: 'M.S. @ Kyushu University',
  portfolioHubUrl: 'https://maziyekd.github.io/',
  githubProfileUrl: 'https://github.com/MAZIYEkd',
  repoUrl: 'https://github.com/MAZIYEkd/sentinel-eval',
  liveDemoUrl: 'https://maziyekd.github.io/sentinel-eval/',
  version: 'v1.0.0',
  suiteProjects: [
    {
      id: 'aegis-flow',
      name: 'Aegis-Flow',
      tagline: 'Fault-Tolerant Multi-Agent Orchestrator',
      liveUrl: 'https://maziyekd.github.io/aegis-flow/',
      repoUrl: 'https://github.com/MAZIYEkd/aegis-flow',
    },
    {
      id: 'prism-rag',
      name: 'Prism-RAG',
      tagline: 'Hybrid Graph-Vector Retrieval Studio',
      liveUrl: 'https://maziyekd.github.io/prism-rag/',
      repoUrl: 'https://github.com/MAZIYEkd/prism-rag',
    },
    {
      id: 'sentinel-eval',
      name: 'Sentinel-Eval',
      tagline: 'Sub-2ms LLM Guardrail Firewall & Eval Harness',
      liveUrl: 'https://maziyekd.github.io/sentinel-eval/',
      repoUrl: 'https://github.com/MAZIYEkd/sentinel-eval',
      current: true,
    },
  ] as SuiteProjectLink[],
} as const;
