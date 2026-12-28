const pw = require("playwright"),
  chromium = pw[process.env.TEST_BROWSER || "chromium"];
const assert = require("node:assert/strict");
(async () => {
  const browser = await chromium.launch({
    executablePath: process.env.LOCAL_CHROME || undefined,
    args: process.env.TEST_BROWSER === "webkit" ? [] : ["--no-sandbox"],
  });
  try {
    {
      const assert = require("node:assert/strict");
      const p = await browser.newPage({ viewport: { width: 320, height: 740 } });
      const pageErrors = [];
      p.on("pageerror", (e) => pageErrors.push(e.message));
      p.setDefaultTimeout(10000);
      const download = async (selector) => {
        const [d] = await Promise.all([p.waitForEvent("download"), p.click(selector)]);
        assert(await d.path());
      };
      await p.goto(new URL("datasets.html", process.env.SOC_URL || "http://127.0.0.1:8765/").href);
      for (const width of [320, 601, 768, 920, 1024, 1440]) {
        await p.setViewportSize({ width, height: 740 });
        assert(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth &&
          [...document.querySelectorAll("td")].every(td => td.scrollWidth <= td.clientWidth + 1)), "Dataset overflow at " + width);
      }
      await p.setViewportSize({ width: 320, height: 740 });
      await p.goto(new URL("shift.html", process.env.SOC_URL || "http://127.0.0.1:8765/").href);
      assert(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await p.selectOption("#minutes", "10");
      assert.match(await p.innerText("#replay"), /Trial 2/);
      await p.check("#host");
      assert((await p.locator("#rows tr").count()) > 4);
      await p.fill("#facts", "W01 recorded");
      await p.fill("#action", "Ask the account owner");
      await download("#save");
      for (const k of ["duplicate", "different-host", "missing-account"])
        await p.selectOption("#scenario", k);
      assert.deepEqual(pageErrors, []);
      await p.close();
    }

    const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    for (const width of [320, 390, 1280]) {
      await page.setViewportSize({ width, height: 800 });
      await page.goto(process.env.SOC_URL || "http://127.0.0.1:8765/");
      await page.waitForFunction(
        () => document.querySelector("#lesson-title")?.textContent.length > 0,
      );
      for (const [i, correct] of [1, 2, 0].entries()) {
        assert.equal(await page.locator("#progress").textContent(), "Lesson " + (i + 1) + " of 3");
        await page
          .locator('input[name="choice"]')
          .nth((correct + 1) % 3)
          .check();
        await page.locator("#check").click();
        assert.match(await page.locator("#feedback").textContent(), /Not quite/);
        assert.equal(await page.locator("#next").isVisible(), false);
        await page.locator('input[name="choice"]').nth(correct).check();
        await page.locator("#check").click();
        assert.match(await page.locator("#feedback").textContent(), /Correct/);
        assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
        if (i < 2) await page.locator("#next").click();
      }
      assert(await page.locator("#complete").isVisible());
      await page.screenshot({ path: "soc-lesson-" + width + ".png", fullPage: true });
      await page.locator("#restart").click();
      assert.equal(await page.locator("#progress").textContent(), "Lesson 1 of 3");
    }
    await page.setViewportSize({ width: 1280, height: 800 });
    for (const [name, count] of [["practice", 1040], ["large", 7800]]) {
      await page.goto(new URL("workspace.html?sample=" + name, process.env.SOC_URL || "http://127.0.0.1:8765/").href);
      assert.match(await page.innerText(".first-case"), new RegExp(count + " events"));
      assert.equal(await page.innerText("#events"), String(count));
      assert.equal(await page.isVisible(".casefile"), false);
      assert.doesNotMatch(await page.innerText(".first-case"), /13 events|SOC-AUTH-001/);
    }
    await page.goto(
      new URL("workspace.html", process.env.SOC_URL || "http://127.0.0.1:8765/").href,
    );
    await page.waitForFunction(() => document.querySelector("#events").textContent === "13");
    assert.equal(await page.locator("#alerts").textContent(), "2");
    assert.equal(await page.locator("#quality").textContent(), "2");
    await page.keyboard.press("Tab");
    assert.equal(await page.evaluate(() => document.activeElement.className), "skip-link");
    await page.keyboard.press("Enter");
    assert.equal(await page.evaluate(() => document.activeElement.id), "top");
    {
      const pending = page.waitForEvent("download");
      await page.click("#brief-download");
      const brief = await pending;
      const content = require("node:fs").readFileSync(await brief.path(), "utf8");
      assert.ok(content.startsWith("Investigation brief"));
      assert.ok(content.includes("UNIQUE EVENTS\n13"));
    }
    for (const [filter, count] of [["gap", 2], ["signal", 5], ["unflagged", 6], ["all", 13]]) {
      await page.locator("#focus-filter").selectOption(filter);
      assert.equal(await page.locator("#rows tr").count(), count);
    }
    await page.locator("#search").fill("host-a");
    assert.equal(await page.locator("#rows tr").count(), 6);
    await page.locator("#search").fill("no-such-event");
    assert.equal(await page.locator("#rows tr").count(), 0);
    assert.match(await page.locator("#page-status").textContent(), /No matching/);
    await page.locator("#search").fill("");
    await page.locator("#source").selectOption("linux");
    assert.equal(await page.locator("#rows tr").count(), 4);
    await page.locator("#source").selectOption("all");
    await page.locator("#scenario").selectOption("duplicate");
    assert.equal(await page.locator("#duplicates").textContent(), "1");
    await page.locator("#scenario").selectOption("different-host");
    assert.equal(await page.locator("#alerts").textContent(), "1");
    await page.locator("#scenario").selectOption("conflict");
    assert.match(await page.locator("#status").textContent(), /rejected/);
    assert.equal(await page.locator("#events").textContent(), "—");
    await page.locator("#scenario").selectOption("reference");
    await page.locator("#note").fill("Draft should survive");
    await page.locator("#queue button").nth(1).click();
    await page.locator("#queue button").nth(0).click();
    assert.equal(await page.locator("#note").inputValue(), "Draft should survive");
    await page.locator("#note").fill("");
    await page.locator("#disposition").selectOption("Closed");
    await page.locator("#save").click();
    assert.match(await page.locator("#status").textContent(), /rationale/);
    await page.locator("#note").fill("Verify independent evidence.");
    await page.locator("#save").click();
    assert.match(await page.locator("#status").textContent(), /saved/);
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      page.locator("#export").click(),
    ]);
    assert.equal(download.suggestedFilename(), "soc-investigation.json");
    const fs = require("node:fs");
    const data = JSON.parse(fs.readFileSync(await download.path(), "utf8"));
    assert.equal(data.reviews[0].note, "Verify independent evidence.");
    page.on("dialog", (d) => d.accept());
    const raw = await page.evaluate(() => SOC.input("reference").map(JSON.stringify).join("\n"));
    await page
      .locator("#import")
      .setInputFiles({ name: "evidence.jsonl", mimeType: "text/plain", buffer: Buffer.from(raw) });
    await page.waitForFunction(() =>
      document.querySelector("#provenance").textContent.includes("Local import"),
    );
    assert.equal(await page.locator("#alerts").textContent(), "2");
    assert.equal(await page.locator("#scenario").inputValue(), "local");
    await page
      .locator("#import")
      .setInputFiles({ name: "bad.jsonl", mimeType: "text/plain", buffer: Buffer.from("{}") });
    await page.waitForFunction(() =>
      document.querySelector("#status").textContent.includes("previous evidence retained"),
    );
    assert.equal(await page.locator("#events").textContent(), "13");
    const large = await page.evaluate(() =>
      Array.from({ length: 250 }, (_, i) => ({
        ...SOC.input("reference")[0],
        id: "large-" + i,
        host: "fixture-" + i,
      }))
        .map(JSON.stringify)
        .join("\n"),
    );
    await page
      .locator("#import")
      .setInputFiles({ name: "large.jsonl", mimeType: "text/plain", buffer: Buffer.from(large) });
    await page.waitForFunction(() => document.querySelector("#events").textContent === "250");
    assert.match(await page.innerText(".first-case"), /250 events/);
    assert(await page.isHidden(".casefile"));
    assert.equal(await page.locator("#rows tr").count(), 100);
    await page.locator("#next").click();
    assert.equal(await page.locator("#page-status").textContent(), "101–200 of 250 events");
    await page.locator("#next").click();
    assert.equal(await page.locator("#rows tr").count(), 50);
    assert.equal(await page.locator("#next").isDisabled(), true);
    await page.locator("#search").fill("fixture-249");
    assert.equal(await page.locator("#rows tr").count(), 1);
    assert.equal(await page.locator("#previous").isDisabled(), true);
    await page.locator("#scenario").selectOption("reference");
    await page.selectOption("#scenario", "reference");
    await page.click("#focus-events");
    assert.equal(await page.locator("#rows tr").count(), 4);
    await page.click("#all-events");
    assert.equal(await page.locator("#rows tr").count(), 13);
    assert.deepEqual(errors, []);
    await page.setViewportSize({ width: 320, height: 720 });
    assert.equal(
      await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
      true,
    );
    assert.deepEqual(errors, []);
    await page.screenshot({ path: "soc-mobile.png", fullPage: true });
    for (const width of [320, 390, 768, 1024, 1280, 1440]) {
      await page.setViewportSize({ width, height: 800 });
      const geometry = await page.evaluate(() => ({
        page: document.documentElement.scrollWidth,
        viewport: innerWidth,
        guide: document.querySelector(".first-case").getBoundingClientRect().width,
        record: document.querySelector("#rows td")?.dataset.label,
      }));
      assert(geometry.page <= width, JSON.stringify({ width, ...geometry }));
      assert(geometry.guide > 0);
      assert.equal(geometry.record, "Event");
    }
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(
      await page
        .locator("#rows tr")
        .first()
        .evaluate((n) => getComputedStyle(n).display),
      "grid",
    );
    await page.screenshot({ path: "soc-phone-390.png", fullPage: true });
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.screenshot({ path: "soc-desktop.png", fullPage: true });
    console.log(
      "PASS: scenario execution, evidence filter, failure rejection, analyst rationale, JSON export and mobile layout",
    );
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
