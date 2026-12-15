#!/usr/bin/env node
import { tryFastPath } from "axi-sdk-js/fast-path";
import { VERSION } from "../src/version.js";

const argv = process.argv.slice(2);
// The hook runs on every agent tool call: load only the guard, never the CLI graph.
// `hook --help`, or a terminal on stdin (nothing to read), gets the CLI's usage instead of waiting on stdin.
if (argv[0] === "hook" && !argv.includes("--help") && !argv.includes("-h") && !process.stdin.isTTY) {
  const { runHook } = await import("../src/hook/entry.js");
  process.exitCode = await runHook();
} else if (!tryFastPath(argv, { version: VERSION })) {
  const { main } = await import("../src/cli.js");
  await main();
}
