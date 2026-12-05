// The web app against a local nectere-server, with examples/fake_runner playing a computer that runs
// a session: sign in, pair, invite, approve a device, read its session, answer an approval, send a
// message and Stop. Needs NECTERE_E2E_URL (http://localhost:...), OWNER_TOKEN and FAKE_RUNNER.
import { test, expect } from '@playwright/test';
import { spawn, type ChildProcess } from 'node:child_process';
import { signIn, typeInto, withOwnerToken } from './helpers';

const owner = process.env.OWNER_TOKEN;
const runnerBin = process.env.FAKE_RUNNER;
test.skip(!owner || !runnerBin, 'set OWNER_TOKEN and FAKE_RUNNER (see e2e/README.md)');

let runner: ChildProcess | undefined;
let log = '';
test.afterAll(() => runner?.kill());

async function runnerSays(text: string) {
  await expect.poll(() => log, { timeout: 30_000 }).toContain(text);
}

test('drive a session from the web app', async ({ page, baseURL }) => {
  // Notifications: record them instead of showing them, and let the test say whether the tab is hidden.
  await page.addInitScript(() => {
    const w = window as any;
    w.__notes = [];
    w.__hidden = false;
    Object.defineProperty(Document.prototype, 'hidden', { get: () => w.__hidden });
    w.Notification = class {
      static permission = 'granted';
      static requestPermission = () => Promise.resolve('granted');
      onclick: unknown = null;
      constructor(title: string, options?: { body?: string }) {
        w.__notes.push({ title, body: options?.body });
      }
      close() {}
    };
  });
  await test.step('sign in as the owner and pair this browser', async () => {
    await page.goto('/');
    await signIn(page, withOwnerToken(owner!));
    await page.getByRole('button', { name: 'Pair this browser' }).click();
    // The first device is trusted at once, and the app opens on the sessions.
    await expect(page.getByText('Nothing needs you')).toBeVisible();
  });

  await test.step('turn on notifications, then leave the tab', async () => {
    await page.getByRole('button', { name: 'Notify me when a session needs me' }).click();
    await expect(page.getByRole('button', { name: 'Notifications on: turn off' })).toBeVisible();
    await page.evaluate(() => ((window as any).__hidden = true));
  });

  await test.step('create an invite link (in Settings)', async () => {
    await page.getByRole('button', { name: 'Settings' }).click();
    await page.getByRole('button', { name: 'Create invite link' }).click();
    await expect(page.getByText(/\/invite\/[0-9a-f]{64}/)).toBeVisible();
  });

  await test.step('approve the computer by its code', async () => {
    runner = spawn(runnerBin!, [], { env: { ...process.env, NECTERE_URL: baseURL, NECTERE_OWNER_TOKEN: owner } });
    runner.stdout?.on('data', (d) => (log += d));
    runner.stderr?.on('data', (d) => (log += d));
    await runnerSays('paired as');
    const code = log.match(/code ([A-Z0-9]{16})/)![1].match(/.{4}/g)!.join(' ');
    await page.getByRole('button', { name: 'Approve' }).click();
    await expect(page.getByText(code).first()).toBeVisible(); // the dialog shows the same code
    await page.getByRole('button', { name: 'Codes match — approve' }).click();
    await runnerSays('synced');
    await page.getByRole('button', { name: 'Back' }).click();
  });

  await test.step('the session waiting on an approval is listed under Needs you', async () => {
    await expect(page.getByText('Needs you', { exact: true })).toBeVisible();
    await expect(page).toHaveTitle('(1) nectere');
    // The tab was in the background: a notification said so.
    await expect
      .poll(() => page.evaluate(() => (window as any).__notes.map((n: { title: string }) => n.title)))
      .toContain('Waiting for you: Try phone control');
    await page.evaluate(() => ((window as any).__hidden = false));
    await page.getByText('Try phone control').click(); // the session's title, from its sealed envelope
    await expect(page.getByText('Fix the flaky test')).toBeVisible();
    await expect(page.getByText('The agent asks to use Bash')).toBeVisible();
  });

  await test.step('answer the approval', async () => {
    await page.getByRole('button', { name: 'Allow', exact: true }).click();
    await runnerSays('"decision":"allow"');
    await expect(page.getByText('(fake runner) approval answered: "allow"')).toBeVisible();
    await expect(page.getByText('Last command: completed').first()).toBeVisible();
    await expect(page.getByText('Nothing needs you')).toBeVisible();
    await expect(page).toHaveTitle('nectere');
  });

  await test.step('send a message', async () => {
    // Shift+Enter adds a line; Enter sends.
    await typeInto(page, 'Message the agent', 'now update');
    await page.keyboard.press('Shift+Enter');
    await page.keyboard.type('the changelog');
    await page.keyboard.press('Enter');
    await runnerSays('"text":"now update\\nthe changelog"');
    await expect(page.getByText('(fake runner) got your message: now update\nthe changelog')).toBeVisible();
  });

  await test.step('stop the turn', async () => {
    await page.getByRole('button', { name: 'Stop' }).click();
    await runnerSays('{"kind":"stop"}');
  });
});
