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
  await test.step('sign in as the owner and pair this browser', async () => {
    await page.goto('/');
    await signIn(page, withOwnerToken(owner!));
    await page.getByRole('button', { name: 'Pair this browser' }).click();
    await expect(page.getByText('trusted').first()).toBeVisible();
  });

  await test.step('create an invite link', async () => {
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
  });

  await test.step('open the session, decrypted in the browser', async () => {
    await page.getByText(/claude · \d+ events/).click();
    await expect(page.getByText('Fix the flaky test')).toBeVisible();
    await expect(page.getByText('The agent asks to use Bash')).toBeVisible();
  });

  await test.step('answer the approval', async () => {
    await page.getByRole('button', { name: 'Allow', exact: true }).click();
    await runnerSays('"decision":"allow"');
    await expect(page.getByText('(fake runner) approval answered: "allow"')).toBeVisible();
    await expect(page.getByText('Last command: completed').first()).toBeVisible();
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
