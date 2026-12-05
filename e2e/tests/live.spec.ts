// The hosted web app against the live server: choose the server, sign in with a test account's
// password, see the account, sign out. It pairs nothing, so it leaves nothing behind. Needs
// NECTERE_E2E_URL (the hosted app), LIVE_SERVER, LIVE_LOGIN and LIVE_PASSWORD.
import { test, expect } from '@playwright/test';
import { signIn, typeInto, withPassword } from './helpers';

const server = process.env.LIVE_SERVER;
const login = process.env.LIVE_LOGIN;
const password = process.env.LIVE_PASSWORD;
test.skip(!server || !login || !password, 'set LIVE_SERVER, LIVE_LOGIN and LIVE_PASSWORD');

test('the hosted app signs in to the live server', async ({ page }) => {
  await page.goto('/');
  await typeInto(page, 'Server address', server!);
  await page.getByRole('button', { name: 'Connect' }).click();
  await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible();
  await expect(page.getByRole('group', { name: new RegExp(`^Server: ${new URL(server!).origin}`) })).toBeVisible();
  await signIn(page, withPassword(login!, password!));
  await expect(page.getByText('Your account')).toBeVisible();
  await expect(page.getByText('Sessions').or(page.getByText('This browser is not a device yet'))).toBeVisible();
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible();
});
