import { build } from '../src/extensions/sdk.js';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';

const root = 'examples/plugins';
for (const entry of readdirSync(root, { withFileTypes: true })) {
  if (!entry.isDirectory() || !/^[a-z-]+$/.test(entry.name)) continue;
  build(join(root, entry.name, entry.name + '.json'));
  console.log('Built', entry.name);
}
