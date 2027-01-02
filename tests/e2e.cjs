// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

/* Run against a fresh demo server with a built console (make web), started with DUVORA_ADMIN_PASSWORD;
   pass the same value as DUVORA_PASSWORD.
   npm install --no-save playwright@1.63.0 && npx playwright install chromium
   PLAYWRIGHT_CHANNEL=chrome uses an installed Google Chrome instead. */
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const fs = require('node:fs');

const URL = process.env.DUVORA_URL || 'http://127.0.0.1:8787';
const USER = process.env.DUVORA_USER || 'admin';
// The password the server was started with (DUVORA_ADMIN_PASSWORD).
const PASSWORD = process.env.DUVORA_PASSWORD;

async function shot(page, name) {
  // Let the mega menu close and the page fade-in finish before capturing.
  await page.mouse.move(1400, 1000);
  await page.waitForTimeout(800);
  await page.screenshot({ path: `test-results/${name}.png`, fullPage: true });
}

async function menu(page, group, item) {
  await page.getByRole('button', { name: group, exact: true }).click();
  await page.getByRole('region', { name: group }).getByRole('button', { name: new RegExp('^' + item) }).click();
}

(async () => {
  const browser = await chromium.launch({ headless: true, channel: process.env.PLAYWRIGHT_CHANNEL || undefined });
  // DUVORA_E2E_INSECURE_TLS=1 accepts a deployment's self-signed certificate (test runs only).
  const page = await browser.newPage({ viewport: { width: 1440, height: 1080 }, ignoreHTTPSErrors: process.env.DUVORA_E2E_INSECURE_TLS === '1' });
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (msg) => {
    if (msg.type() === 'error' && !/status of (401|503)/.test(msg.text())) errors.push(msg.text());
  });
  fs.mkdirSync('test-results', { recursive: true });

  await page.goto(URL);
  await page.getByRole('heading', { name: 'Sign in to Duvora' }).waitFor();
  assert.equal(await page.getByRole('alert').count(), 0);
  await shot(page, 'login');

  await page.getByLabel('Username').fill(USER);
  await page.getByLabel('Password').fill('wrong-password');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByText('Wrong username or password.').waitFor();

  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('heading', { name: 'Infrastructure, in control.' }).waitFor();
  await page.getByText('FLEET PULSE').waitFor();
  await shot(page, 'overview');

  // The session is an HttpOnly cookie: a reload stays signed in and no key is in storage.
  await page.reload();
  await page.getByRole('heading', { name: 'Infrastructure, in control.' }).waitFor();
  assert.equal(await page.evaluate(() => document.cookie), '');
  assert.equal(await page.evaluate(() => Object.keys(localStorage).filter((k) => k !== 'duvora-theme').length), 0);

  await menu(page, 'Fleet', 'Devices');
  await page.getByRole('checkbox', { name: 'Select bf3-01', exact: true }).check();
  await menu(page, 'Operate', 'Isolation');
  await page.getByRole('button', { name: 'Create policy' }).click();
  await page.getByRole('button', { name: 'Preview change' }).click();
  await page.getByText('Only the local simulation model will change.').waitFor();
  await page.getByRole('button', { name: 'Apply simulation', exact: true }).click();
  await page.getByRole('heading', { name: 'Every change, accounted for.' }).waitFor();
  await page.locator('tbody tr').filter({ hasText: 'isolate' }).getByText('succeeded', { exact: true }).waitFor({ timeout: 15000 });

  await menu(page, 'Operate', 'Isolation');
  await page.locator('#eval-ip').fill('8.8.8.8');
  await page.getByRole('button', { name: 'Evaluate', exact: true }).click();
  await page.getByText('DENY · simulation only').waitFor();

  await menu(page, 'Operate', 'Operations');
  page.once('dialog', (d) => d.accept());
  await page.getByRole('button', { name: 'Roll back' }).first().click();
  await page.getByText('rolled-back', { exact: true }).waitFor({ timeout: 10000 });

  // Steering: the demo rule set, a decision test, a simulated steer plan, and bypass with typed confirmation.
  await menu(page, 'Operate', 'Steering');
  await page.getByRole('heading', { name: 'Policies to steer by' }).waitFor();
  await page.getByRole('table', { name: 'Rule sets' }).getByText('ai-gateway', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Evaluate', exact: true }).click();
  await page.getByText('DROP by drop-tor-exits').waitFor();
  await page.getByRole('table', { name: 'Device steering' }).getByRole('row', { name: /bf3-04/ }).getByRole('button', { name: 'Steer' }).click();
  await page.getByRole('button', { name: 'Preview change' }).click();
  await page.getByRole('button', { name: 'Apply simulation', exact: true }).click();
  await page.getByRole('heading', { name: 'Every change, accounted for.' }).waitFor();
  await page.locator('tbody tr').filter({ hasText: 'steer' }).getByText('succeeded', { exact: true }).first().waitFor({ timeout: 15000 });
  await menu(page, 'Operate', 'Steering');
  await page.getByRole('table', { name: 'Device steering' }).getByRole('row', { name: /bf3-04/ }).getByText('shadow').waitFor();
  page.once('dialog', (d) => d.accept('BYPASS bf3-04'));
  await page.getByRole('table', { name: 'Device steering' }).getByRole('row', { name: /bf3-04/ }).getByRole('button', { name: 'Bypass' }).click();
  await page.getByRole('table', { name: 'Device steering' }).getByRole('row', { name: /bf3-04/ }).getByText(/^on · operator/).waitFor();
  await shot(page, 'steering');

  await menu(page, 'Operate', 'Services');
  await page.getByRole('heading', { name: 'Resource headroom' }).waitFor();
  await page.getByRole('cell', { name: 'Arm cores' }).waitFor();

  await menu(page, 'AI security', 'AI traffic');
  await page.getByRole('heading', { name: 'Where AI traffic goes' }).waitFor();
  await page.getByRole('heading', { name: 'AI services running on nodes' }).waitFor();
  await shot(page, 'ai-traffic');
  await menu(page, 'AI security', 'Threats');
  await page.getByRole('heading', { name: 'Images and models before they deploy' }).waitFor();
  await menu(page, 'AI security', 'Playbooks');
  await page.getByRole('heading', { name: 'Prepare the response, never apply it' }).waitFor();
  await page.getByRole('table', { name: 'Playbooks' }).waitFor();
  await menu(page, 'Govern', 'Agents');
  await page.getByRole('heading', { name: 'Who is reporting' }).waitFor();
  await page.getByText('Not configured.').waitFor();

  await menu(page, 'Fleet', 'Topology');
  await page.getByRole('img', { name: 'Fleet topology' }).waitFor();
  await shot(page, 'topology');

  await menu(page, 'Fleet', 'Telemetry');
  await page.getByRole('heading', { name: 'Device trends' }).waitFor();

  await menu(page, 'Monitor', 'Incidents');
  await page.getByText('Device health degraded on bf3-03').first().waitFor({ timeout: 15000 });
  await shot(page, 'incidents');
  await page.getByRole('row', { name: /Device health degraded on bf3-03/ }).getByRole('button', { name: 'Explain' }).click();
  await page.getByText('source degraded').waitFor();
  await page.getByText('Assembled from rule-based checks of the evidence.').waitFor();

  await menu(page, 'Monitor', 'Insights');
  await page.getByRole('heading', { name: 'Away from baseline' }).waitFor();
  await page.getByText('Set DUVORA_AI_URL and DUVORA_AI_MODEL').waitFor();
  await shot(page, 'insights');

  // Without a language model the copilot opens but explains that none is configured.
  await page.getByRole('button', { name: 'Ask copilot' }).click();
  await page.getByRole('complementary', { name: 'Ops copilot' }).getByText('No language model configured').waitFor();
  // Asking twice re-renders the conversation; the panel once blanked the page here.
  for (const question of ['what is open?', 'and now?']) {
    await page.locator('#copilot-q').fill(question);
    await page.getByRole('button', { name: 'Send' }).click();
    await page.getByRole('complementary', { name: 'Ops copilot' }).getByText('The copilot needs an LLM', { exact: false }).waitFor();
    await page.getByRole('complementary', { name: 'Ops copilot' }).getByText(question, { exact: true }).waitFor();
  }
  await page.getByRole('button', { name: 'Close copilot' }).click();

  await menu(page, 'Monitor', 'Alert rules');
  await page.getByRole('table', { name: 'Alert rules' }).waitFor();

  await menu(page, 'Monitor', 'Scorecard');
  await page.getByRole('heading', { name: 'How the score is built' }).waitFor();

  await menu(page, 'Monitor', 'Report');
  await page.getByRole('heading', { name: 'Shift briefing' }).waitFor();
  await page.getByRole('button', { name: 'AI summary' }).click();
  await page.getByText('Generated from the briefing data; no language model is configured.').waitFor();
  await page.getByRole('heading', { name: /^AI posture: \d+/ }).waitFor();

  await menu(page, 'Govern', 'Users');
  await page.getByLabel('New username').fill('auditor');
  await page.getByLabel('New user password').fill('auditor-password');
  await page.getByRole('button', { name: 'Add user' }).click();
  await page.getByRole('table', { name: 'Users' }).getByText('auditor', { exact: true }).waitFor();
  await shot(page, 'users');

  // Change control: label a device, group by label, then a window that refuses an apply without a reason.
  await menu(page, 'Fleet', 'Devices');
  page.once('dialog', (d) => d.accept('tier=edge'));
  await page.getByRole('table', { name: 'Devices' }).getByRole('row', { name: /bf3-02/ }).getByRole('button', { name: 'Labels' }).click();
  await page.getByRole('table', { name: 'Devices' }).getByText('tier=edge').waitFor();
  await menu(page, 'Fleet', 'Groups');
  await page.getByLabel('Group id').fill('edge');
  await page.getByLabel('Group labels').fill('tier=edge');
  await page.getByRole('button', { name: 'Save group' }).click();
  await page.getByRole('table', { name: 'Device groups' }).getByRole('cell', { name: 'bf3-02' }).waitFor();
  await shot(page, 'groups');

  await menu(page, 'Operate', 'Maintenance');
  const soon = (hours) => {
    const t = new Date(Date.now() + hours * 3600e3);
    return new Date(t - t.getTimezoneOffset() * 60e3).toISOString().slice(0, 16);
  };
  await page.getByLabel('Window id').fill('tomorrow');
  await page.getByLabel('Window devices').fill('bf3-02');
  await page.getByLabel('Window kind').selectOption('once');
  await page.getByLabel('Start (local time)').fill(soon(24));
  await page.getByLabel('End (local time)').fill(soon(26));
  await page.getByRole('button', { name: 'Save window' }).click();
  await page.getByRole('table', { name: 'Maintenance windows' }).getByText('closed').waitFor();
  await page.getByLabel('Silence device').selectOption('bf3-03');
  await page.getByLabel('Silence reason').fill('fan replacement booked');
  await page.getByRole('button', { name: 'Add silence' }).click();
  await page.getByRole('table', { name: 'Silences' }).getByText('fan replacement booked').waitFor();
  await shot(page, 'maintenance');

  await menu(page, 'Fleet', 'Groups');
  await page.getByRole('button', { name: 'Plan upgrade' }).click();
  await page.getByRole('button', { name: 'Preview change' }).click();
  await page.getByText('bf3-02 is outside its maintenance window.').waitFor();
  assert.equal(await page.getByRole('button', { name: 'Apply simulation', exact: true }).isDisabled(), true);
  await shot(page, 'plan-outside-window');
  await page.getByRole('region', { name: 'Plan risk review' }).getByText(/Outside the maintenance window: bf3-02/).waitFor();
  await page.getByRole('button', { name: 'Close dialog' }).click();
  await menu(page, 'Operate', 'Approvals');
  await page.getByRole('table', { name: 'Pending plans' }).getByText('outside window').first().waitFor();
  await page.getByRole('table', { name: 'Pending plans' }).getByRole('button', { name: 'Review' }).first().click();
  await page.getByRole('region', { name: 'Plan risk review' }).waitFor();
  await shot(page, 'approvals');

  await menu(page, 'Monitor', 'Incidents');
  await page.getByRole('row', { name: /Device health degraded on bf3-03/ }).getByRole('button', { name: 'Timeline' }).click();
  await page.getByLabel('Assignee').selectOption('admin');
  await page.getByLabel('Incident note').fill('Fan replacement is booked');
  await page.getByRole('button', { name: 'Add note' }).click();
  await page.getByRole('table', { name: 'Incident timeline' }).getByText('Fan replacement is booked').waitFor();
  await shot(page, 'incident-timeline');

  await page.getByRole('row', { name: /Device health degraded on bf3-03/ }).getByRole('button', { name: 'Similar' }).click();
  await page.getByText('No similar earlier incident is retained.').waitFor();
  await page.getByRole('button', { name: 'Draft report' }).click();
  await page.getByLabel('Post-incident report draft').getByText('Fan replacement is booked').waitFor();
  await shot(page, 'incident-report');

  // A described change is only a draft until it is applied.
  await menu(page, 'Operate', 'Draft changes');
  await page.getByLabel('Change request').fill('silence packet-drops on bf3-04 for 2 hours because of a cable swap');
  await page.getByRole('button', { name: 'Draft', exact: true }).click();
  const card = page.getByRole('group', { name: 'Suggested change' });
  await card.getByText('Read by the built-in rules.', { exact: false }).waitFor();
  assert.equal(await page.evaluate(() => fetch('/api/v1/silences').then((r) => r.json()).then((s) => s.filter((x) => x.device === 'bf3-04').length)), 0);
  await shot(page, 'draft');
  await card.getByRole('button', { name: 'Apply draft' }).click();
  await card.getByText('Applied and recorded in the audit trail.').waitFor();
  assert.equal(await page.evaluate(() => fetch('/api/v1/silences').then((r) => r.json()).then((s) => s.filter((x) => x.device === 'bf3-04').length)), 1);
  await page.getByRole('heading', { name: 'Alerts that keep coming back' }).waitFor();

  await menu(page, 'Govern', 'Audit trail');
  await page.getByText('user.created').first().waitFor();
  await page.getByRole('button', { name: 'Verify chain' }).click();
  await page.getByText(/retained events verified/).waitFor();
  await page.getByLabel('Action or prefix').fill('incident.note');
  await page.getByRole('table', { name: 'Audit events' }).getByText('incident.note-added').first().waitFor();
  await shot(page, 'audit');
  await page.getByLabel('Action or prefix').fill('');

  await menu(page, 'Fleet', 'Drift');
  await page.getByRole('table', { name: 'Drift report' }).getByText('simulated', { exact: true }).first().waitFor();
  assert.equal(await page.getByRole('table', { name: 'Drift report' }).getByText('in-sync', { exact: true }).count(), 0);
  await shot(page, 'drift');

  await menu(page, 'Govern', 'Configuration');
  const exported = await page.evaluate(() => fetch('/api/v1/config/export').then((r) => r.json()));
  exported.alert_rules.find((r) => r.id === 'temperature-high').threshold = 70;
  await page.getByLabel('Or paste it here').fill(JSON.stringify(exported, null, 2));
  await page.getByRole('button', { name: 'Preview difference' }).click();
  await page.getByRole('table', { name: 'Configuration diff' }).getByText('~ temperature-high').waitFor();
  await shot(page, 'config');
  await page.getByRole('button', { name: 'Import 1 change' }).click();
  await page.getByText('Imported 1 change.').waitFor();

  await menu(page, 'Govern', 'Users');
  await page.getByLabel('Token name').fill('e2e');
  await page.getByLabel('Token lifetime').selectOption('7');
  await page.getByRole('button', { name: 'Create token' }).click();
  await page.getByText('Copy this token now').waitFor();
  await shot(page, 'tokens');
  await menu(page, 'Govern', 'Audit trail');

  await page.getByRole('button', { name: 'Switch to dark mode' }).click();
  await shot(page, 'audit-dark');

  await page.getByRole('button', { name: 'Log out' }).click();
  await page.getByRole('heading', { name: 'Sign in to Duvora' }).waitFor();

  // A viewer sees the console but no write controls.
  await page.getByLabel('Username').fill('auditor');
  await page.getByLabel('Password').fill('auditor-password');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await menu(page, 'Operate', 'Isolation');
  assert.equal(await page.getByRole('button', { name: 'Create policy' }).isDisabled(), true);

  assert.deepEqual(errors, []);
  await browser.close();
  console.log('Console workflow passed');
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
