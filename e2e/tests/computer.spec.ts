// Starting a session from the web app on a real computer: the `nexus` CLI (NEXUS_BIN, built from the
// nexus repo) signed in to a local nectere-server, paired by this browser, connected to it with
// `nexus devices phone`, and running `nexus devices serve` with a stand-in `claude`. Needs
// NECTERE_E2E_URL (http://localhost:...), OWNER_TOKEN and NEXUS_BIN.
import { test, expect, type Page } from '@playwright/test';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signIn, withOwnerToken } from './helpers';

const owner = process.env.OWNER_TOKEN;
const nexusBin = process.env.NEXUS_BIN;
test.skip(!owner || !nexusBin, 'set OWNER_TOKEN and NEXUS_BIN (see e2e/README.md)');

const home = mkdtempSync(join(tmpdir(), 'nectere-computer-e2e-'));
const project = join(home, 'code', 'hello-app');
const env = {
  ...process.env,
  HOME: home,
  NEXUS_DEVICE_KEY_STORE: 'file',
  NEXUS_SESSION_SYNC: '1',
  // Speaks Claude Code's stream-json protocol, as a session started on the computer needs.
  NEXUS_CLAUDE_BIN: join(__dirname, 'stand-in-claude.mjs'),
  NO_COLOR: '1',
};
const running: ChildProcess[] = [];
test.afterAll(() => running.forEach((p) => p.kill()));

function nexus(args: string[]) {
  const r = spawnSync(nexusBin!, args, { env, encoding: 'utf8', timeout: 60_000 });
  return { code: r.status, out: `${r.stdout}${r.stderr}` };
}

/** Runs the CLI in the background (under a terminal when it needs one), collecting its output. */
function background(args: string[], { tty = false } = {}) {
  // Python's pty gives the CLI a terminal and passes our piped stdin through (on macOS and Linux).
  const p = tty
    ? spawn('python3', ['-c', 'import pty, sys; pty.spawn(sys.argv[1:])', nexusBin!, ...args], { env: { ...env, COLUMNS: '200' } })
    : spawn(nexusBin!, args, { env });
  running.push(p);
  const out = { text: '' };
  p.stdout?.on('data', (d) => (out.text += d));
  p.stderr?.on('data', (d) => (out.text += d));
  return { p, out };
}

/** Signs the CLI in to the server as the owner, through the device flow. */
async function signInCli(base: string) {
  const start = await (await fetch(`${base}/v1/auth/device`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })).json();
  const approve = await fetch(`${base}/device/approve`, {
    method: 'POST',
    body: new URLSearchParams({ user_code: start.user_code, owner_token: owner! }),
  });
  expect(approve.status).toBe(200);
  const token = await (
    await fetch(`${base}/v1/auth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ device_code: start.device_code, grant_type: 'urn:ietf:params:oauth:grant-type:device_code' }),
    })
  ).json();
  mkdirSync(join(home, '.nexus', 'factory'), { recursive: true });
  writeFileSync(join(home, '.nexus', 'factory', 'config.json'), JSON.stringify({ url: base, apiKey: token.access_token }), { mode: 0o600 });
}

async function browserCode(page: Page) {
  const code = page.getByText(/^[A-Z2-7]{4} [A-Z2-7]{4} [A-Z2-7]{4} [A-Z2-7]{4}$/).first();
  await expect(code).toBeVisible();
  return (await code.textContent())!;
}

test('start a session on a computer from the web app', async ({ page, baseURL }) => {
  test.setTimeout(180_000);
  mkdirSync(project, { recursive: true });
  spawnSync('git', ['init', '-q', project]);

  await test.step('sign in and pair this browser (the trust root)', async () => {
    await page.goto('/');
    await signIn(page, withOwnerToken(owner!));
    await page.getByRole('button', { name: 'Pair this browser' }).click();
    await expect(page.getByText('Nothing needs you')).toBeVisible();
  });

  await test.step('pair the computer: the CLI confirms the browser, the browser approves it', async () => {
    await signInCli(baseURL!);
    await page.getByRole('button', { name: 'Settings' }).click();
    const mine = await browserCode(page);
    const pair = background(['devices', 'pair', '--name', 'Test Mac', '--approver-code', mine]);
    await page.getByRole('button', { name: 'Approve' }).click({ timeout: 30_000 });
    await page.getByRole('button', { name: 'Codes match — approve' }).click();
    await expect.poll(() => pair.out.text, { timeout: 30_000 }).toContain('Approved.');
    await page.getByRole('button', { name: 'Back' }).click();
  });

  await test.step('the computer offers a folder and serves', async () => {
    let r = nexus(['devices', 'folders', 'add', project]);
    expect(r.code, r.out).toBe(0);
    r = nexus(['devices', 'control', 'on']);
    expect(r.code, r.out).toBe(0);
  });

  await test.step('connect this browser with the link `nexus devices phone` shows', async () => {
    const phone = background(['devices', 'phone'], { tty: true });
    await expect.poll(() => phone.out.text, { timeout: 30_000 }).toMatch(/xyz\.nexus\.app:\/\/connect#invite=[A-Za-z0-9_-]+/);
    const link = phone.out.text.match(/xyz\.nexus\.app:\/\/connect#invite=[A-Za-z0-9_-]+/)![0];

    await page.getByRole('button', { name: 'New session' }).click();
    await page.getByText('Connect this browser to a computer').click();
    await page.getByLabel('Connection link').fill(link);
    await page.getByRole('button', { name: 'Continue' }).click();
    // The computer's name (its host name) comes from the signed link.
    await expect(page.getByText(/^Connect this browser to .+\?$/)).toBeVisible();
    await page.getByRole('button', { name: 'Connect', exact: true }).click();
    await expect(page.getByText(/^Waiting for /)).toBeVisible();

    // The computer shows the browser's code; the person compares it and approves there.
    await expect.poll(() => phone.out.text, { timeout: 30_000 }).toContain('asks to connect');
    const shown = phone.out.text.match(/this code: ([A-Z2-7 ]{19})/)![1];
    await expect(page.getByText(shown)).toBeVisible();
    phone.p.stdin!.write('y\n');
    await expect.poll(() => phone.out.text, { timeout: 30_000 }).toContain('Connected');
    await expect(page.getByText('New session', { exact: true })).toBeVisible({ timeout: 30_000 });
  });

  await test.step('start a session in the folder', async () => {
    const serve = background(['devices', 'serve']);
    try {
      // The computer appears once it serves, and lists its folder through a sealed request and reply.
      await expect(page.getByRole('radio', { name: /Online/ })).toBeVisible({ timeout: 30_000 });
      await expect(page.getByRole('radio', { name: /hello-app/ })).toBeVisible({ timeout: 30_000 });
    } catch (e) {
      console.log(`nexus devices serve said:\n${serve.out.text}`);
      throw e;
    }
    await page.getByLabel('First message').fill('Say hello');
    await page.getByRole('button', { name: 'Start session' }).click();
    // The new session opens, synced from the computer.
    await expect(page.getByText('Done: Say hello')).toBeVisible({ timeout: 60_000 });
  });

  await test.step('send it another message', async () => {
    await page.getByLabel('Message the agent').fill('and goodbye');
    await page.keyboard.press('Enter');
    await expect(page.getByText('Done: and goodbye')).toBeVisible({ timeout: 60_000 });
  });
});
