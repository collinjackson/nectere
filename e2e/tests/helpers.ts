import { expect, type Page } from '@playwright/test';

/** Signs in through the device flow: the approval page opens in a popup; `approve` fills it in. */
export async function signIn(page: Page, approve: (popup: Page) => Promise<void>) {
  const popup = page.waitForEvent('popup');
  await page.getByRole('button', { name: 'Sign in' }).click();
  const p = await popup;
  await p.waitForLoadState();
  await approve(p);
  await expect(p.getByText('Approved.')).toBeVisible();
  await p.close();
  await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible();
}

export const withOwnerToken = (token: string) => async (p: Page) => {
  await p.getByText("Or sign in as the server's owner").click();
  await p.getByLabel('Owner token').fill(token);
  await p.getByRole('button', { name: 'Approve' }).click();
};

export const withPassword = (login: string, password: string) => async (p: Page) => {
  await p.getByLabel('Login').fill(login);
  await p.getByLabel('Password').fill(password);
  await p.getByRole('button', { name: 'Approve' }).click();
};

/** Types into a Flutter text field: Flutter edits through an input it creates once the field has
 *  focus, so focus the field, wait for that input, then type. The field must start empty. */
export async function typeInto(page: Page, name: string, text: string) {
  await page.getByRole('textbox', { name }).click();
  const editor = page.locator('flt-text-editing-host input, flt-text-editing-host textarea');
  // The input is real but invisible (Flutter draws the text itself): wait until it exists, then type.
  await editor.first().waitFor({ state: 'attached' });
  await page.keyboard.type(text);
}
