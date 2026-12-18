import { expect, test } from "@playwright/test";

import { authCookieName } from "../src/lib/auth-cookie";
import { randomUUID } from "node:crypto";

const longSkillName = `regression-skill-${"long-name-".repeat(16)}`;
const task = {
  id: "73",
  name: "CI layout task",
  description: "Task action layout regression",
  goal: "Check fixed operation column layout",
  status: "running",
  created_at: new Date().toISOString(),
  created_unix: Math.floor(Date.now() / 1000),
  goals_total: 0,
  goals_met: 0,
  findings: { critical: 0, high: 0, medium: 0, low: 0 },
  in_flight: 0,
};

test.beforeEach(async ({ context, page, baseURL }) => {
  if (!baseURL) throw new Error("Playwright baseURL is required");
  const token = randomUUID();
  const name = authCookieName(new URL(baseURL).port);
  await context.addCookies([{ name, value: token, url: baseURL }]);
  await context.addInitScript((value) => {
    localStorage.setItem("sisrc_token", value);
  }, token);

  await page.route("**/api/**", async (route) => {
    const { pathname } = new URL(route.request().url());
    let response: Record<string, unknown> = {};

    if (pathname === "/api/skills") {
      response = {
        skills: [
          {
            name: longSkillName,
            description: "Layout regression fixture",
            files: [],
            calls: 0,
            tasks: 0,
            usage_agents: [],
            mcps: [],
          },
        ],
      };
    } else if (pathname === "/api/skills/missing") {
      response = { missing: [] };
    } else if (pathname === "/api/tasks") {
      response = { tasks: [task], active: task.id };
    } else if (pathname === "/api/task-categories") {
      response = { categories: [] };
    } else if (pathname === "/api/agents") {
      response = { agents: [] };
    } else if (pathname === "/api/mcp/servers") {
      response = { servers: [] };
    }

    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(response),
    });
  });
});

test("layout preferences use Chinese labels and retain their selection", async ({ page }) => {
  await page.goto("/function/tasks");
  const preferencesButton = page.getByRole("button", { name: "界面偏好" });
  await preferencesButton.click();
  const preferences = page.getByRole("dialog").filter({ hasText: "自定义主题、字体和页面布局。" });
  await expect(preferences.getByRole("radio")).toHaveText([
    "浅色",
    "深色",
    "跟随系统",
    "居中",
    "全宽",
    "固定在顶部",
    "随页面滚动",
    "内嵌",
    "标准",
    "悬浮",
    "仅保留图标",
    "完全收起",
  ]);
  await preferences.getByRole("radio", { name: "居中" }).click();
  await page.reload();
  await preferencesButton.click();
  await expect(preferences.getByRole("radio", { name: "居中" })).toBeChecked();
});

test("long unused Skill names wrap inside the overview column", async ({ page }) => {
  const pageErrors: string[] = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));

  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto("/system/skills");

  const skillTag = page.getByRole("button", { name: longSkillName, exact: true }).last();
  await expect(skillTag).toBeVisible();

  const bounds = await skillTag.boundingBox();
  if (!bounds) throw new Error("Skill tag has no bounding box");
  expect(bounds.height).toBeGreaterThan(24);

  const textLayout = await skillTag
    .locator("span")
    .last()
    .evaluate((element) => ({
      overflowWrap: getComputedStyle(element).overflowWrap,
      scrollWidth: element.scrollWidth,
      clientWidth: element.clientWidth,
    }));
  expect(textLayout.overflowWrap).toBe("anywhere");
  expect(textLayout.scrollWidth).toBeLessThanOrEqual(textLayout.clientWidth + 1);
  expect(pageErrors).toEqual([]);
});

test("task operation controls remain within the sticky action column", async ({ page }) => {
  const pageErrors: string[] = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));

  await page.setViewportSize({ width: 734, height: 900 });
  await page.goto("/function/tasks");

  const row = page.getByRole("row", { name: /CI layout task/ });
  await expect(row).toBeVisible();
  const actionCell = row.getByRole("cell").last();
  const actionLinks = actionCell.locator("a, button");
  const tableContainer = row.locator('xpath=ancestor::div[@data-slot="table-container"]');
  await expect(tableContainer).toBeVisible();
  await expect(actionLinks).toHaveCount(5);
  await expect(actionCell.getByRole("button", { name: "暂停任务" })).toBeVisible();

  const beforeScroll = await actionCell.boundingBox();
  if (!beforeScroll) throw new Error("Task action cell has no bounding box before scrolling");

  const scroll = await tableContainer.evaluate((element) => {
    const container = element as HTMLElement;
    const before = container.scrollLeft;
    container.scrollLeft = container.scrollWidth;
    return {
      before,
      after: container.scrollLeft,
      scrollWidth: container.scrollWidth,
      clientWidth: container.clientWidth,
    };
  });
  expect(scroll.scrollWidth).toBeGreaterThan(scroll.clientWidth);
  expect(scroll.after).toBeGreaterThan(scroll.before);

  await actionCell.hover();
  const hoverBackgroundAlpha = await actionCell.evaluate((cell) => {
    const canvas = document.createElement("canvas");
    const context = canvas.getContext("2d");
    if (!context) throw new Error("Canvas 2D context is unavailable");
    context.fillStyle = getComputedStyle(cell).backgroundColor;
    context.fillRect(0, 0, 1, 1);
    return context.getImageData(0, 0, 1, 1).data[3];
  });
  expect(hoverBackgroundAlpha).toBe(255);

  const afterScroll = await actionCell.boundingBox();
  if (!afterScroll) throw new Error("Task action cell has no bounding box after scrolling");
  expect(Math.abs(afterScroll.x + afterScroll.width - (beforeScroll.x + beforeScroll.width))).toBeLessThanOrEqual(1);

  const layout = await actionCell.evaluate((cell) => {
    const cellBounds = cell.getBoundingClientRect();
    const actions = Array.from(cell.querySelectorAll("a, button"), (action) => {
      const bounds = action.getBoundingClientRect();
      return { left: bounds.left, right: bounds.right };
    });
    return { cellLeft: cellBounds.left, cellRight: cellBounds.right, viewportWidth: innerWidth, actions };
  });

  for (const action of layout.actions) {
    expect(action.left).toBeGreaterThanOrEqual(layout.cellLeft - 1);
    expect(action.right).toBeLessThanOrEqual(layout.cellRight + 1);
    expect(action.left).toBeGreaterThanOrEqual(0);
    expect(action.right).toBeLessThanOrEqual(layout.viewportWidth + 1);
  }
  expect(pageErrors).toEqual([]);
});

test("floating assistant opens a chat popover on its left without navigating", async ({ page }) => {
  await page.route("**/api/assistant/status", (route) =>
    route.fulfill({
      json: { enabled: true, realtime: false, task_counts: {}, tasks: [], pending_approvals: [], honeypot_pending: [] },
    }),
  );
  await page.route("**/api/assistant/chat", (route) =>
    route.fulfill({ json: { reply: "当前有 1 个暂停任务。", profile_id: 1 } }),
  );

  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto("/function/tasks");
  const trigger = page.getByRole("button", { name: /白泽助手对话/ });
  await trigger.click();

  const popover = page.getByRole("dialog", { name: "白泽助手对话" });
  await expect(popover).toBeVisible();
  await expect(popover).toHaveAttribute("data-side", "left");
  await expect(page).toHaveURL(/\/function\/tasks$/);

  const triggerBounds = await trigger.boundingBox();
  const popoverBounds = await popover.boundingBox();
  if (!triggerBounds || !popoverBounds) throw new Error("Assistant popover has no bounding box");
  expect(popoverBounds.x + popoverBounds.width).toBeLessThanOrEqual(triggerBounds.x);

  await popover.getByRole("textbox", { name: "向助手提问" }).fill("现在有哪些暂停任务？");
  await popover.getByRole("button", { name: "发送", exact: true }).click();
  await expect(popover.getByText("当前有 1 个暂停任务。")).toBeVisible();

  await popover.getByRole("button", { name: "关闭助手对话" }).click();
  await expect(popover).not.toBeVisible();
});

test("asset interception is embedded before model configuration", async ({ page }) => {
  await page.route("**/api/intercept/rules", (route) => route.fulfill({ json: { rules: [] } }));
  await page.route("**/api/intercept/tool-config", (route) => route.fulfill({ json: { enabled_tools: [] } }));
  await page.route("**/api/asset-intercept/rules", (route) =>
    route.fulfill({
      json: {
        rules: [
          {
            id: 1,
            enabled: true,
            kind: "exact_domain",
            pattern: "example.gov.cn",
            note: "资产拦截标签测试",
            builtin: false,
          },
        ],
      },
    }),
  );

  await page.goto("/system/intercept");
  await expect(page.getByRole("tab")).toHaveText(["拦截规则", "资产拦截", "模型配置"]);
  await expect(page.locator('a[href="/system/intercept/assets"]')).toHaveCount(0);

  await page.getByRole("tab", { name: "资产拦截" }).click();
  await expect(page.getByRole("cell", { name: "example.gov.cn" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "资产拦截", exact: true })).toHaveCount(0);

  await page.goto("/system/intercept/assets");
  await expect(page.getByRole("heading", { name: "资产拦截", exact: true })).toBeVisible();
  await expect(page.getByRole("cell", { name: "example.gov.cn" })).toBeVisible();
});

test("create task form stays centered on desktop and mobile", async ({ page }) => {
  await page.route("**/api/companies", (route) => route.fulfill({ json: [] }));
  await page.route("**/api/llm/profiles", (route) => route.fulfill({ json: { profiles: [] } }));
  await page.route("**/api/task-templates", (route) => route.fulfill({ json: { templates: [] } }));
  await page.route("**/api/cyberspace-search/providers", (route) => route.fulfill({ json: { providers: [] } }));
  await page.goto("/function/tasks");
  await page.getByRole("button", { name: "新建任务", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "新建任务" });
  await expect(dialog).toBeVisible();
  await expect(dialog).toHaveAttribute("data-centered", "true");
  await expect(dialog.getByRole("button", { name: "创建", exact: true })).toBeVisible();

  for (const viewport of [
    { width: 1280, height: 900 },
    { width: 390, height: 844 },
  ]) {
    await page.setViewportSize(viewport);
    await expect.poll(async () => (await dialog.boundingBox())?.x ?? -1).toBeGreaterThanOrEqual(0);
    const bounds = await dialog.boundingBox();
    if (!bounds) throw new Error("Create task dialog has no bounding box");
    expect(Math.abs(bounds.x + bounds.width / 2 - viewport.width / 2)).toBeLessThanOrEqual(1);
    expect(Math.abs(bounds.y + bounds.height / 2 - viewport.height / 2)).toBeLessThanOrEqual(1);
    expect(bounds.x).toBeGreaterThanOrEqual(0);
    expect(bounds.y).toBeGreaterThanOrEqual(0);
    expect(bounds.x + bounds.width).toBeLessThanOrEqual(viewport.width + 1);
    expect(bounds.y + bounds.height).toBeLessThanOrEqual(viewport.height + 1);
  }
});
