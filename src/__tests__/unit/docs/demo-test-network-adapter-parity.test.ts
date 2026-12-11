// Flow contract: Demo and Test Network execute the same GW managers through IVaultRepository; all-local injects VaultMemRepository and Expo may inject SQLite without copying use cases.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

describe('Demo/Test Network adapter parity', () => {
  it('keeps the invariant synchronized across README, AGENTS and skill', () => {
    const root = process.cwd();
    const contract = [
      'README.md',
      'AGENTS.md',
      '.codex/skills/preserve-demo-test-network-adapter-parity/SKILL.md',
    ].map(path => readFileSync(join(root, path), 'utf8')).join('\n');
    expect(contract).toMatch(/Demo and Test Network.*same.*managers/is);
    expect(contract).toMatch(/Expo.*SQLite/is);
    expect(contract).toMatch(/Firestore must not.*Demo/is);
    expect(contract).toMatch(/all-local portal[\s\S]*(does not|no)[\s\S]*(start or require|requires?)[\s\S]*Chat/is);
    expect(contract).toMatch(/dedicated RTC provider/is);
    expect(contract).toMatch(/unanswered audio[\s\S]*Communications/is);
    expect(contract).toMatch(/synthetic-card[\s\S]*GW[\s\S]*adapter/is);
  });
});
