// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

/* Two-person approval in the browser. Run against a fresh demo server started with DUVORA_TWO_PERSON=1
   and a built console; environment variables as for e2e.cjs. */
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const fs = require('node:fs');

const URL = process.env.DUVORA_URL || 'http://127.0.0.1:8787';
const USER = process.env.DUVORA_USER || 'admin';
// The password the server was started with (DUVORA_ADMIN_PASSWORD).
const PASSWORD = process.env.DUVORA_PASSWORD;
const SECOND = 'approver';
const SECOND_PASSWORD = 'approver-password';

async function shot(page, name) {
  await page.mouse.move(1400, 1000);
  await page.waitForTimeout(800);
  await page.screenshot({ path: `test-results/${name}.png`, fullPage: true });
}

async function menu(page, group, item) {
  await page.getByRole('button', { name: group, exact: true }).click();
  await page.getByRole('region', { name: group }).getByRole('button', { name: new RegExp('^' + item) }).click();
}

async function signIn(page, user, password) {
  await page.getByLabel('Username').fill(user);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('button', { name: 'Log out' }).waitFor();
}

async function signOut(page) {
  await page.getByRole('button', { name: 'Log out' }).click();
  await page.getByRole('heading', { name: 'Sign in to Duvora' }).waitFor();
}

(async () => {
  const browser = await chromium.launch({ headless: true, channel: process.env.PLAYWRIGHT_CHANNEL || undefined });
  const page = await browser.newPage({ viewport: { width: 1440, height: 1080 }, ignoreHTTPSErrors: process.env.DUVORA_E2E_INSECURE_TLS === '1' });
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (msg) => {
    if (msg.type() === 'error' && !/status of 401/.test(msg.text())) errors.push(msg.text());
  });
  fs.mkdirSync('test-results', { recursive: true });

  await page.goto(URL);
  await signIn(page, USER, PASSWORD);
  await menu(page, 'Govern', 'Users');
  await page.getByLabel('New username').fill(SECOND);
  await page.getByLabel('New user role').selectOption('admin');
  await page.getByLabel('New user password').fill(SECOND_PASSWORD);
  await page.getByRole('button', { name: 'Add user' }).click();
  await page.getByRole('table', { name: 'Users' }).getByText(SECOND, { exact: true }).waitFor();

  // The creator previews a change and cannot apply it alone.
  await menu(page, 'Fleet', 'Devices');
  await page.getByRole('checkbox', { name: 'Select bf3-01', exact: true }).check();
  await menu(page, 'Operate', 'Isolation');
  await page.getByRole('button', { name: 'Create policy' }).click();
  await page.getByRole('button', { name: 'Preview change' }).click();
  await page.getByText('A different administrator must approve this plan').waitFor();
  await page.getByRole('region', { name: 'Plan risk review' }).getByText('Waiting for a second administrator.').waitFor();
  assert.equal(await page.getByRole('button', { name: 'Apply simulation', exact: true }).count(), 0);
  await shot(page, 'two-person-preview');
  await page.getByRole('button', { name: 'Close dialog' }).click();

  await menu(page, 'Operate', 'Approvals');
  // The demo also has playbook drafts waiting; this check is about the plan made above.
  const plans = page.getByRole('table', { name: 'Pending plans' }).locator('tbody tr').filter({ hasText: 'isolate' });
  await plans.getByText('waiting', { exact: true }).waitFor();
  assert.equal(await plans.getByRole('button', { name: 'Approve' }).count(), 0);
  assert.equal(await plans.getByRole('button', { name: 'Apply' }).count(), 0);
  await shot(page, 'two-person-waiting');
  await signOut(page);

  // The second administrator reviews and approves, and cannot apply someone else's plan.
  await signIn(page, SECOND, SECOND_PASSWORD);
  await menu(page, 'Operate', 'Approvals');
  await plans.getByRole('button', { name: 'Review' }).click();
  await page.getByRole('region', { name: 'Plan risk review' }).waitFor();
  await plans.getByRole('button', { name: 'Approve' }).click();
  await plans.getByText(`by ${SECOND}`).waitFor();
  assert.equal(await plans.getByRole('button', { name: 'Apply' }).count(), 0);
  await shot(page, 'two-person-approved');
  await signOut(page);

  await signIn(page, USER, PASSWORD);
  await menu(page, 'Operate', 'Approvals');
  await plans.getByText(`by ${SECOND}`).waitFor();
  page.once('dialog', (d) => d.accept('APPLY SIMULATION'));
  await plans.getByRole('button', { name: 'Apply' }).click();
  await plans.waitFor({ state: 'detached' });
  await menu(page, 'Operate', 'Operations');
  await page.locator('tbody tr').filter({ hasText: 'isolate' }).getByText('succeeded', { exact: true }).waitFor({ timeout: 15000 });
  await menu(page, 'Govern', 'Audit trail');
  await page.getByRole('table', { name: 'Audit events' }).getByText('plan.approved').first().waitFor();
  await shot(page, 'two-person-audit');

  assert.deepEqual(errors, []);
  await browser.close();
  console.log('Two-person approval workflow passed');
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
