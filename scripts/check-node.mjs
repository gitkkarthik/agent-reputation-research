// Plain JavaScript so it runs, and fails clearly, on Node versions that cannot strip TypeScript types.
const REQUIRED = [22, 18, 0];
const current = process.versions.node.split(".").map(Number);
const ok = current[0] > REQUIRED[0] || (current[0] === REQUIRED[0] && (current[1] > REQUIRED[1] || (current[1] === REQUIRED[1] && current[2] >= REQUIRED[2])));
if (!ok) {
  console.error(`agent-reputation-research needs Node.js >= ${REQUIRED.join(".")} (runs TypeScript via Node type stripping). Found ${process.versions.node}.`);
  process.exit(1);
}
