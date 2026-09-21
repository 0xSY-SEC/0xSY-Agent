import { existsSync, rmSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { app, dialog } from "electron";

/**
 * 二开分家（2026-09-21）：数据根 ~/.zcode → ~/.0xsy-agent。
 * 本模块必须是 desktop main 的第一个副作用 import（先于 EarlyDataBaseDir /
 * EarlyChromiumHardwareAcceleration 读取新库 setting.json）。
 *
 * 首次启动一次性迁移：全量复制，排除 runtime/（provider 二进制可按需重建且体积最大）。
 * 迁移守卫：正式版 ZCode（或旧共库 0xSY Agent 测试版）正在运行时，SQLite/setting 处于
 * 活跃写状态，拷贝会得到损坏副本——原生弹窗拦截并退出，用户退出旧版后重开即自动重试。
 * 显式设置了 ZCODE_DATA_BASE_DIR / ZCODE_HOME（dev、e2e、隔离启动）时不做迁移。
 */
const LEGACY_HOME_NAME = ".zcode";
const TARGET_HOME_NAME = ".0xsy-agent";

function isLegacyProcessRunning(): boolean {
  if (process.platform === "win32") {
    // ZCode.exe = 安装正式版；"0xSY Agent.exe" = 旧共库测试版（dist/win-unpacked）。
    return ["ZCode.exe", "0xSY Agent.exe"].some((name) => {
      const result = spawnSync("tasklist", ["/FI", `IMAGENAME eq ${name}`, "/FO", "CSV", "/NH"], {
        encoding: "utf8",
      });
      return (result.stdout ?? "").includes(`"${name}"`);
    });
  }
  const result = spawnSync("pgrep", ["-x", "ZCode"], { encoding: "utf8" });
  return (result.stdout ?? "").trim().length > 0;
}

function copyLegacyHome(home: string): "ok" | "failed" {
  const legacy = join(home, LEGACY_HOME_NAME);
  const target = join(home, TARGET_HOME_NAME);
  if (process.platform === "win32") {
    const result = spawnSync(
      "robocopy",
      [
        legacy,
        target,
        "/E",
        "/COPY:DAT",
        "/DCOPY:DAT",
        "/R:1",
        "/W:1",
        "/NFL",
        "/NDL",
        "/NP",
        "/XD",
        join(legacy, "runtime"),
      ],
      { stdio: "ignore" },
    );
    // robocopy 退出码 0-7 均为成功（1 = 有文件被复制）。
    return result.status !== null && result.status < 8 ? "ok" : "failed";
  }
  const result = spawnSync("cp", ["-a", legacy, target], { stdio: "ignore" });
  return result.status === 0 ? "ok" : "failed";
}

export function applyDataHomeMigration(): void {
  if (process.env.ZCODE_DATA_BASE_DIR?.trim() || process.env.ZCODE_HOME?.trim()) {
    return;
  }
  const home = homedir();
  const legacy = join(home, LEGACY_HOME_NAME);
  const target = join(home, TARGET_HOME_NAME);
  if (existsSync(target) || !existsSync(legacy)) {
    return;
  }
  if (isLegacyProcessRunning()) {
    dialog.showErrorBox(
      "0xSY Agent 数据迁移",
      "检测到正式版 ZCode（或旧版 0xSY Agent）正在运行。\n\n" +
        "首次启动需要把 ~/.zcode 迁移到 ~/.0xsy-agent，旧程序运行中的数据库会被拷成损坏副本。\n" +
        "请先完全退出 ZCode（包括托盘），再重新打开 0xSY Agent，迁移会自动重试。",
    );
    app.exit(1);
    return;
  }
  if (copyLegacyHome(home) === "failed") {
    // 清掉半成品目录，下次启动可完整重试；避免"存在即跳过"把残缺库当完整数据。
    rmSync(target, { recursive: true, force: true });
    dialog.showErrorBox(
      "0xSY Agent 数据迁移失败",
      "从 ~/.zcode 复制到 ~/.0xsy-agent 失败（磁盘空间不足或权限问题？）。\n已清理残留，请处理后重试，或手动复制这两个目录。",
    );
    app.exit(1);
  }
}

applyDataHomeMigration();
