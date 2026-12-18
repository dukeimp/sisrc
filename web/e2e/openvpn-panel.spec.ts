import { expect, test } from "@playwright/test";

import { authCookieName } from "../src/lib/auth-cookie";
import type { OpenVPNProfile, OpenVPNStatus, ProxyVPNPayload } from "../src/lib/proxyvpn-api";
import { randomUUID } from "node:crypto";

function payload(openvpn: OpenVPNStatus, message?: string): ProxyVPNPayload {
  return {
    config: { mode: "direct", protocol: "http", host: "", port: 8080, username: "", has_password: false },
    subscriptions: [],
    nodes: [],
    rotation: {
      mode: "manual",
      interval_sec: 60,
      request_count: 0,
      request_threshold: 20,
      failover_probe_interval: 60,
      failover_threshold: 2,
      waf_enabled: false,
      waf_threshold: 3,
      waf_window_sec: 60,
      cooldown_sec: 3,
      request_seen: 0,
      usable_count: 0,
      running: false,
      entry_active: false,
      llm_enabled: false,
      last_probe_ok: false,
      probe_url: "https://api.ipify.org",
    },
    probe: { running: false, done: 0, total: 0, ok: 0, bad: 0, results: [] },
    switches: [],
    probes: {},
    capabilities: {
      protocols: ["direct", "http", "socks5"],
      subscription: true,
      node_selection: true,
      supported_vpn_types: ["openvpn"],
      note: "OpenVPN test fixture",
    },
    openvpn,
    message,
  };
}

const initialStatus = (): OpenVPNStatus => ({
  configured: false,
  available: true,
  active: false,
  running: false,
  updated_at: 0,
  profiles: [],
});

test("manages multiple OpenVPN profiles and accounts, then switches egress", async ({ context, page, baseURL }) => {
  if (!baseURL) throw new Error("Playwright baseURL is required");
  const token = randomUUID();
  await context.addCookies([{ name: authCookieName(new URL(baseURL).port), value: token, url: baseURL }]);
  await context.addInitScript((value) => localStorage.setItem("sisrc_token", value), token);

  let status = initialStatus();
  let uploadedBody: Record<string, unknown> | undefined;
  let savedAccount: Record<string, unknown> | undefined;
  let startedPath = "";
  await page.route("**/api/**", async (route) => {
    const request = route.request();
    const pathname = new URL(request.url()).pathname;
    let body: unknown = {};
    if (pathname === "/api/proxyvpn" && request.method() === "GET") {
      body = payload(status);
    } else if (pathname === "/api/proxyvpn/openvpn/profiles" && request.method() === "POST") {
      uploadedBody = request.postDataJSON() as Record<string, unknown>;
      const profile: OpenVPNProfile = {
        id: `profile-${status.profiles.length + 1}`,
        name: String(uploadedBody.name),
        remote: uploadedBody.name === "client" ? "198.51.100.20:1192" : "192.0.2.10:1194",
        allow_no_server_identity: Boolean(uploadedBody.allow_no_server_identity),
        legacy_no_tls_auth: true,
        accounts: [],
        created_at: 1,
        updated_at: 1,
      };
      status = {
        ...status,
        configured: true,
        updated_at: 1,
        profiles: [...status.profiles, profile],
      };
      body = payload(status, "专线配置已保存");
    } else if (pathname.endsWith("/accounts") && request.method() === "PUT") {
      savedAccount = request.postDataJSON() as Record<string, unknown>;
      const profileId = pathname.split("/").at(-2) ?? "";
      const account = {
        id: "account-1",
        username: String(savedAccount.username),
        has_password: Boolean(savedAccount.password),
        created_at: 1,
        updated_at: 1,
      };
      status = {
        ...status,
        updated_at: 2,
        profiles: status.profiles.map((profile) =>
          profile.id === profileId ? { ...profile, accounts: [account] } : profile,
        ),
      };
      body = payload(status, "账号已保存");
    } else if (pathname.endsWith("/start") && request.method() === "POST") {
      startedPath = pathname;
      const parts = pathname.split("/");
      const accountId = parts.at(-2) ?? "";
      const profileId = parts.at(-4) ?? "";
      status = {
        ...status,
        // Deliberately leave both flags false: a persisted active selection
        // must still expose Stop so the user can reset a stale tunnel state.
        active: false,
        running: false,
        active_profile_id: profileId,
        active_account_id: accountId,
        listen_url: "socks5://127.0.0.1:19001",
      };
      body = payload(status, "OpenVPN 专线已启用");
    } else if (pathname === "/api/proxyvpn/openvpn/stop" && request.method() === "POST") {
      status = {
        ...status,
        active: false,
        running: false,
        active_profile_id: undefined,
        active_account_id: undefined,
        listen_url: undefined,
      };
      body = payload(status, "OpenVPN 专线已停用");
    } else if (pathname.includes("/api/proxyvpn/openvpn/profiles/") && request.method() === "DELETE") {
      const parts = pathname.split("/");
      const isAccount = parts.at(-2) === "accounts";
      const profileId = isAccount ? (parts.at(-3) ?? "") : (parts.at(-1) ?? "");
      if (isAccount) {
        status = {
          ...status,
          profiles: status.profiles.map((profile) =>
            profile.id === profileId ? { ...profile, accounts: [] } : profile,
          ),
        };
      } else {
        status = {
          ...status,
          configured: status.profiles.length > 1,
          profiles: status.profiles.filter((profile) => profile.id !== profileId),
        };
      }
      body = payload(status, isAccount ? "账号已删除" : "专线配置已删除");
    }
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
  });

  page.on("dialog", (dialog) => void dialog.accept());

  await page.goto("/system/proxyvpn");
  await expect(page.getByRole("button", { name: "OpenVPN 专线", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "手动固定", exact: true })).toHaveCount(0);
  await expect(page.locator("#openvpn-profile")).toHaveCount(0);

  // First profile: the add action opens a dialog and uploads once.
  await page.getByRole("button", { name: "新增专线", exact: true }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.locator("#openvpn-profile").setInputFiles({
    name: "32.220.ovpn",
    mimeType: "text/plain",
    buffer: Buffer.from("client\ndev tun\nproto udp\nremote 192.0.2.10 1194\nauth-user-pass\n<ca>\nfixture\n</ca>\n"),
  });
  await expect(page.getByText("仅校验 CA 链", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "保存专线", exact: true }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByText("192.0.2.10:1194", { exact: true })).toBeVisible();
  expect(uploadedBody).toMatchObject({ name: "32.220", allow_no_server_identity: true });
  expect(String(uploadedBody?.content)).toContain("remote 192.0.2.10 1194");

  // Save one account through the account dialog.
  await page.getByRole("button", { name: "添加账号", exact: true }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.locator("#openvpn-account-username").fill("vpn-user");
  await page.locator("#openvpn-account-password").fill("vpn-password");
  await page.getByRole("button", { name: "保存账号", exact: true }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByText("vpn-user", { exact: true })).toBeVisible();
  await expect(page.getByText("已保存密码", { exact: true })).toBeVisible();
  expect(savedAccount).toMatchObject({ username: "vpn-user", password: "vpn-password" });
  await expect(page.locator("#openvpn-account-password")).toHaveCount(0);

  // Enable the account -> platform egress switches.
  await page.getByRole("button", { name: "启用", exact: true }).click();
  await expect(page.getByText("当前启用", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "停止专线", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "停止", exact: true })).toBeVisible();
  await expect(page.getByText("socks5://127.0.0.1:19001", { exact: true })).toBeVisible();
  expect(startedPath).toBe("/api/proxyvpn/openvpn/profiles/profile-1/accounts/account-1/start");

  // The current account itself exposes Stop and restores the previous egress.
  await page.getByRole("button", { name: "停止", exact: true }).click();
  await expect(page.getByRole("button", { name: "启用", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "停止专线", exact: true })).toHaveCount(0);

  // Upload a second profile; both appear in the list and each row is deletable.
  await page.getByRole("button", { name: "新增专线", exact: true }).click();
  await page.locator("#openvpn-profile").setInputFiles({
    name: "client.ovpn",
    mimeType: "text/plain",
    buffer: Buffer.from(
      "client\ndev tun\nproto tcp\nremote 198.51.100.20 1192\ncipher AES-128-CBC\nauth SHA1\nauth-user-pass\n<ca>\nfixture\n</ca>\n",
    ),
  });
  await page.getByRole("button", { name: "保存专线", exact: true }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByText("198.51.100.20:1192", { exact: true })).toBeVisible();
  await expect(page.getByText("192.0.2.10:1194", { exact: true })).toBeVisible();

  const secondProfileRow = page
    .locator("section[aria-label='专线节点列表'] > div > div")
    .filter({ hasText: "198.51.100.20:1192" });
  await secondProfileRow.getByRole("button", { name: "删除", exact: true }).click();
  await expect(page.getByText("198.51.100.20:1192", { exact: true })).toHaveCount(0);
  await expect(page.getByText("192.0.2.10:1194", { exact: true })).toBeVisible();
});
