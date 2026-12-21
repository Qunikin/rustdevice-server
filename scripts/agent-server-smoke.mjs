// Manual smoke test for the RustDevice 21122 agent hub (`rustdevice-agent-server`).
// Build/start the hub from the rustdevice-server root first, then:
//   node scripts/agent-server-smoke.mjs ws://127.0.0.1:21122 <token>
// Covers registration, device lists, delegated control delivery, started/ended notifications,
// /api/delegated, and target-disconnect cleanup.
const base = process.argv[2] ?? 'ws://127.0.0.1:21122';
const token = process.argv[3] ?? '';
const httpBase = base.replace(/^ws/, 'http');
const auth = token ? { Authorization: `Bearer ${token}` } : {};

function query(params) {
  const search = new URLSearchParams(params);
  if (token) search.set('token', token);
  return search.toString();
}

async function connect(deviceId, role, name) {
  const ws = new WebSocket(`${base}/ws/agent?${query({ device_id: deviceId, role, name })}`);
  const messages = [];
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve, { once: true });
    ws.addEventListener('error', reject, { once: true });
  });
  ws.addEventListener('message', (event) => messages.push(JSON.parse(event.data)));
  return { ws, messages };
}

function waitFor(messages, predicate, timeoutMs = 4000) {
  return new Promise((resolve, reject) => {
    const deadline = Date.now() + timeoutMs;
    const tick = () => {
      const found = messages.find(predicate);
      if (found) return resolve(found);
      if (Date.now() > deadline) return reject(new Error('timeout waiting for message'));
      setTimeout(tick, 25);
    };
    tick();
  });
}

async function sendControl(fromDevice, targetDevice, peerId, mode = 'both') {
  const response = await fetch(`${httpBase}/api/control`, {
    method: 'POST',
    headers: { ...auth, 'content-type': 'application/json' },
    body: JSON.stringify({ fromDevice, targetDevice, peerId, mode }),
  });
  if (response.status !== 200) {
    throw new Error(`control HTTP ${response.status}: ${await response.text()}`);
  }
  return response.json();
}

const target = await connect('smoke-target', 'client', 'Smoke target');
await waitFor(target.messages, (m) => m.type === 'hello_ack');
const requester = await connect('smoke-requester', 'client', 'Smoke coordinator');
await waitFor(requester.messages, (m) => m.type === 'hello_ack');
const dsh = await connect('smoke-dsh', 'dsh', 'Smoke DSH');
await waitFor(dsh.messages, (m) => m.type === 'hello_ack');

const devices = await (await fetch(`${httpBase}/api/devices`, { headers: auth })).json();
if (!devices.devices?.some((d) => d.deviceId === 'smoke-target' && d.roles.includes('client'))) {
  throw new Error(`target missing from device list: ${JSON.stringify(devices)}`);
}
const dshDevices = await (await fetch(`${httpBase}/api/dsh`, { headers: auth })).json();
if (!dshDevices.devices?.some((d) => d.deviceId === 'smoke-dsh')) {
  throw new Error(`dsh missing: ${JSON.stringify(dshDevices)}`);
}

// --- 1. deliver request, report started, then ended --------------------------
const control = await sendControl('smoke-requester', 'smoke-target', 'device-to-control');
if (!control.requestId) throw new Error(`missing requestId: ${JSON.stringify(control)}`);
const request = await waitFor(
  target.messages,
  (m) => m.type === 'control_request' && m.requestId === control.requestId,
);
if (request.peerId !== 'device-to-control') {
  throw new Error(`unexpected control request: ${JSON.stringify(request)}`);
}
target.ws.send(JSON.stringify({
  type: 'control_result',
  requestId: control.requestId,
  status: 'started',
  fromDevice: 'smoke-requester',
  targetDevice: 'smoke-target',
  peerId: 'device-to-control',
  mode: 'both',
}));
const started = await waitFor(
  requester.messages,
  (m) => m.type === 'delegated_session' &&
    m.requestId === control.requestId && m.status === 'started',
);
if (started.peerId !== 'device-to-control' || started.targetDevice !== 'smoke-target') {
  throw new Error(`unexpected started notification: ${JSON.stringify(started)}`);
}
let delegated = await (await fetch(`${httpBase}/api/delegated`, { headers: auth })).json();
if (delegated.sessions?.length !== 1 ||
    delegated.sessions[0].requestId !== control.requestId) {
  throw new Error(`delegated session missing: ${JSON.stringify(delegated)}`);
}
const forCoordinator = await (await fetch(
  `${httpBase}/api/delegated?fromDevice=smoke-requester`, { headers: auth })).json();
if (forCoordinator.sessions?.length !== 1 ||
    forCoordinator.sessions[0].requestId !== control.requestId) {
  throw new Error(`fromDevice filter missed coordinator session: ${JSON.stringify(forCoordinator)}`);
}
const forOther = await (await fetch(
  `${httpBase}/api/delegated?fromDevice=someone-else`, { headers: auth })).json();
if (forOther.sessions?.length !== 0) {
  throw new Error(`fromDevice filter leaked sessions: ${JSON.stringify(forOther)}`);
}

target.ws.send(JSON.stringify({
  type: 'control_result',
  requestId: control.requestId,
  status: 'ended',
  outOfOrderEcho: true,
}));
await waitFor(
  requester.messages,
  (m) => m.type === 'delegated_session' &&
    m.requestId === control.requestId && m.status === 'ended',
);
delegated = await (await fetch(`${httpBase}/api/delegated`, { headers: auth })).json();
if (delegated.sessions?.length !== 0) {
  throw new Error(`delegated session not removed after ended: ${JSON.stringify(delegated)}`);
}

// --- 2. target disconnect ends an active session -----------------------------
const control2 = await sendControl('smoke-requester', 'smoke-target', 'peer-two', 'audio');
const request2 = await waitFor(
  target.messages,
  (m) => m.type === 'control_request' && m.requestId === control2.requestId,
);
target.ws.send(JSON.stringify({
  type: 'control_result',
  requestId: control2.requestId,
  status: 'started',
  fromDevice: 'smoke-requester',
  targetDevice: 'smoke-target',
  peerId: 'peer-two',
  mode: 'audio',
}));
await waitFor(
  requester.messages,
  (m) => m.type === 'delegated_session' &&
    m.requestId === control2.requestId && m.status === 'started',
);
target.ws.close();
await waitFor(
  requester.messages,
  (m) => m.type === 'delegated_session' &&
    m.requestId === control2.requestId && m.status === 'ended',
);
delegated = await (await fetch(`${httpBase}/api/delegated`, { headers: auth })).json();
if (delegated.sessions?.length !== 0) {
  throw new Error(`delegated session not removed after disconnect: ${JSON.stringify(delegated)}`);
}
if (request2.targetDevice !== 'smoke-target') throw new Error('unexpected second request');

// --- 3. failed result before/after response does not leave a session ---------
const targetReplacement = await connect('smoke-target', 'client', 'Smoke target 2');
await waitFor(targetReplacement.messages, (m) => m.type === 'hello_ack');
const control3 = await sendControl('smoke-requester', 'smoke-target', 'peer-three');
await waitFor(
  targetReplacement.messages,
  (m) => m.type === 'control_request' && m.requestId === control3.requestId,
);
targetReplacement.ws.send(JSON.stringify({
  type: 'control_result',
  requestId: control3.requestId,
  status: 'failed',
  fromDevice: 'smoke-requester',
  targetDevice: 'smoke-target',
  peerId: 'peer-three',
  mode: 'both',
  error: 'demo failure',
}));
const failed = await waitFor(
  requester.messages,
  (m) => m.type === 'delegated_session' &&
    m.requestId === control3.requestId && m.status === 'failed',
);
if (failed.error !== 'demo failure') throw new Error(`missing failure reason: ${JSON.stringify(failed)}`);
delegated = await (await fetch(`${httpBase}/api/delegated`, { headers: auth })).json();
if (delegated.sessions?.length !== 0) {
  throw new Error(`failed request left a session: ${JSON.stringify(delegated)}`);
}

// --- 4. a target reconnect re-reports an active session without a pending request ----
// (The hub has no control_requests entry after a restart; result fields rebuild the record.)
targetReplacement.ws.send(JSON.stringify({
  type: 'control_result',
  requestId: 'recovered-request',
  status: 'started',
  fromDevice: 'smoke-requester',
  targetDevice: 'smoke-target',
  peerId: 'peer-recovered',
  mode: 'screen',
}));
const recovered = await waitFor(
  requester.messages,
  (m) => m.type === 'delegated_session' &&
    m.requestId === 'recovered-request' && m.status === 'started',
);
if (recovered.peerId !== 'peer-recovered' || recovered.mode !== 'screen') {
  throw new Error(`unexpected recovered notification: ${JSON.stringify(recovered)}`);
}
delegated = await (await fetch(`${httpBase}/api/delegated`, { headers: auth })).json();
if (delegated.sessions?.length !== 1 ||
    delegated.sessions[0].requestId !== 'recovered-request') {
  throw new Error(`recovered session missing: ${JSON.stringify(delegated)}`);
}
targetReplacement.ws.send(JSON.stringify({
  type: 'control_result',
  requestId: 'recovered-request',
  status: 'ended',
}));
await waitFor(
  requester.messages,
  (m) => m.type === 'delegated_session' &&
    m.requestId === 'recovered-request' && m.status === 'ended',
);

console.log('smoke ok: control, started/ended, target disconnect, failed result, reconnect recovery');
dsh.ws.close();
requester.ws.close();
targetReplacement.ws.close();
