#!/usr/bin/env node

import { runSandboxTui } from "../src/tui.js";

process.exitCode = await runSandboxTui(process.argv.slice(2));
