import { certificateSet } from './certs.js';
import { startServer as start } from './server.js';

export { crashTest } from './runner.js';
export { SCENARIOS, GROUPS } from './scenarios.js';
export { junit, markdown, summaryText } from './report.js';

/** Starts one scenario for use inside your own tests. Returns the port, the CA to trust and what the client did. */
export async function startServer(options) {
  const certs = options.certs ?? certificateSet();
  return { ...(await start({ ...options, certs })), ca: certs.ca };
}
