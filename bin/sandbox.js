#!/usr/bin/env node

import { main } from "../src/cli.js";
import { localWslRegistration, routesToLocalWsl, runLocalWsl } from '../src/local-wsl-runtime.js';

const args = process.argv.slice(2);
if (routesToLocalWsl(args) && await localWslRegistration()) {
  const result = await runLocalWsl(args);
  process.stdout.write(result.stdout);
  process.stderr.write(result.stderr);
  process.exitCode = result.code;
} else process.exitCode = await main(args);
