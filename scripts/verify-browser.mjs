// Browser regression for the fictional demo. Optional external JSON is read
// locally, never copied into the repository. Run after npm run build:demo.
import { chromium } from "playwright";
import { preview } from "vite";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

const server = await preview({ mode: "demo", preview: { host: "127.0.0.1", port: 4188, strictPort: true } });
const origin = "http://127.0.0.1:4188";
let browser;
try {
  browser = await chromium.launch({
    headless: true,
    ...(process.env.CHROMIUM_EXECUTABLE ? { executablePath: process.env.CHROMIUM_EXECUTABLE, args: ["--no-sandbox", "--disable-dev-shm-usage"] } : {}),
  });
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  const errors = [], external = [];
  page.on("pageerror", e => errors.push(e.message));
  await page.route("**/*", route => {
    if (route.request().url().startsWith(origin + "/")) return route.continue();
    external.push(route.request().url());
    return route.abort();
  });
  await page.goto(origin, { waitUntil: "networkidle" });
  assert.ok(await page.locator("body").evaluate(el => el.classList.contains("awsui-one-theme")));
  const links = await page.locator('.ocsf-nav a[href^="#"]').evaluateAll(a => a.map(x => x.getAttribute("href")).filter(x => x && x !== "#"));
  assert.equal(links.length, 17);
  for (const href of links) {
    await page.locator(`a[href="${href}"]`).first().click();
    await page.getByRole("heading", { name: "Schema details" }).waitFor();
    assert.equal(await page.getByText("This finding could not be rendered", { exact: true }).count(), 0, href);
  }
  await page.locator('a[href="#demo-13"]').click();
  await page.getByRole("heading", { name: "Service exposure with likelihood" }).waitFor();
  await page.getByText("Likelihood ID", { exact: true }).waitFor();
  await page.getByText("Example site", { exact: true }).waitFor();
  await page.getByText("Reported field inventory", { exact: true }).click();
  await page.getByText("physical_site", { exact: true }).first().waitFor();

  const fixture = {
    category_uid: 2, class_uid: 2004, activity_id: 1, type_uid: 200401,
    finding_info: { uid: "browser-example", title: "Fictional browser import" },
    severity_id: 3, metadata: { version: "1.5.0", product: { vendor_name: "Fictional Browser Vendor", name: "Fictional Browser Product" } }
  };
  await page.locator('input[type=file]').first().setInputFiles({ name:"fictional-browser.json", mimeType:"application/json", buffer:Buffer.from(JSON.stringify(fixture)) });
  await page.getByRole("heading", { name: fixture.finding_info.title, exact: true }).waitFor();
  await page.getByText("Compatibility note", { exact: true }).waitFor();
  await page.getByRole("button", { name: "All vendors" }).click();
  await page.getByRole("option", { name: "Fictional Browser Vendor", exact: true }).click();
  assert.equal(await page.locator('.ocsf-nav a[href^="#imported-"]').count(), 1);
  await page.getByRole("button", { name: "Clear filters" }).click();

  let externalCount = 0;
  if (process.argv[2]) {
    for (const name of readdirSync(process.argv[2]).filter(n => n.endsWith(".json")).sort()) {
      const path = join(process.argv[2], name);
      const f = JSON.parse(readFileSync(path,"utf8"));
      const title = f.finding_info?.title ?? f.message ?? f.finding_info?.uid;
      await page.locator('input[type=file]').first().setInputFiles(path);
      if (title) await page.getByRole("heading", { name:title, exact:true }).waitFor();
      assert.equal(await page.getByText("This finding could not be rendered", { exact: true }).count(), 0, name);
      if (f.metadata?.correlation_uid) {
        await page.getByText("View more", { exact: true }).first().click();
        await page.getByText(f.metadata.correlation_uid, { exact: true }).first().waitFor();
      }
      if (f.likelihood_id !== undefined) await page.getByText("Likelihood ID", { exact: true }).first().waitFor();
      console.log("PASS", name, f.metadata?.version);
      externalCount++;
    }
  }
  await page.getByRole("button", { name: "All sources" }).click();
  await page.getByRole("option", { name: "Cisco community mapping pattern (synthetic)", exact: true }).click();
  assert.equal(await page.locator('.ocsf-nav a[href^="#demo-"]').count(), 1);
  await page.getByRole("button", { name: "Clear filters" }).click();
  await page.locator('a[href="#demo-13"]').click();
  await page.setViewportSize({ width:780, height:900 });
  await page.waitForTimeout(400);
  assert.equal(await page.locator(".ocsf-kv__row").first().evaluate(el=>getComputedStyle(el).flexDirection), "row");
  await page.setViewportSize({ width:390, height:844 });
  await page.waitForTimeout(400);
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
  assert.deepEqual(errors, []);
  assert.deepEqual(external, []);
  console.log(`PASS: 17 demo views, fictional local import, filters, narrow layout, ${externalCount} optional external records; no exceptions or outgoing requests.`);
} finally {
  await browser?.close();
  await new Promise((resolve,reject)=>server.httpServer.close(e=>e?reject(e):resolve()));
}
