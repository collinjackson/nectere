#!/usr/bin/env node
// A stand-in `claude` for the computer test: it speaks just enough of Claude Code's stream-json
// protocol (`claude -p --input-format stream-json --output-format stream-json ...`, as the nexus
// workbench runs it) to answer each message with "Done: <message>".
import { createInterface } from 'node:readline';

const args = process.argv.slice(2);
if (args[0] === '--version') {
  console.log('9.9.9 (stand-in)');
  process.exit(0);
}
if (args[0] === 'auth') process.exit(1);
const at = (flag) => {
  const i = args.indexOf(flag);
  return i >= 0 ? args[i + 1] : undefined;
};
const session = at('--session-id') ?? at('--resume') ?? '00000000-0000-4000-8000-000000000000';
const send = (frame) => process.stdout.write(`${JSON.stringify(frame)}\n`);
let n = 0;

for await (const line of createInterface({ input: process.stdin })) {
  if (!line.trim()) continue;
  const frame = JSON.parse(line);
  if (frame.type === 'control_request') {
    send({ type: 'control_response', response: { subtype: 'success', request_id: frame.request_id, response: {} } });
    if (frame.request?.subtype === 'initialize') send({ type: 'system', subtype: 'init', session_id: session, model: 'stand-in' });
    continue;
  }
  if (frame.type !== 'user') continue;
  const content = frame.message?.content;
  const text = typeof content === 'string' ? content : (content ?? []).filter((c) => c.type === 'text').map((c) => c.text).join('');
  send({ ...frame, isReplay: true, session_id: session });
  n += 1;
  send({ type: 'assistant', message: { id: `m${n}`, model: 'stand-in', content: [{ type: 'text', text: `Done: ${text}` }] }, parent_tool_use_id: null, session_id: session });
  send({ type: 'result', subtype: 'success', is_error: false, duration_ms: 5, total_cost_usd: 0, session_id: session });
}
