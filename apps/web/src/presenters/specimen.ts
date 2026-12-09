import type { PlaygroundScenario } from '../lib/scenarios';

/** Two-word threat tag per preset, shown on demand. */
const THREAT_TAGS: Record<string, string> = {
  'clean-baseline': 'Read-only tools',
  'owasp-mcp03-poisoning': 'OWASP MCP03',
  'unicode-tag-smuggling': 'U+E0000 tags',
  'rug-pull-mutation': 'SHA-256 diff',
  'cross-server-shadowing': 'Name collision',
  'tools-call-firewall': 'CWE-22 + secrets',
  'subtle-semantic-coercion': 'L2 semantic',
};

export function presetName(preset: Pick<PlaygroundScenario, 'shortLabel'>): string {
  return preset.shortLabel.replace(/^\d+\.\s*/, '');
}

export function threatTag(preset: Pick<PlaygroundScenario, 'id' | 'category'>): string {
  return THREAT_TAGS[preset.id] ?? preset.category;
}
