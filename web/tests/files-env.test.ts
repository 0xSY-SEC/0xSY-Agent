// File panel APIs/helpers + project container environment APIs/normalizers.
import assert from "node:assert/strict";
import test from "node:test";
import { mapBackendConfigErrorToFields } from "@/components/settings/draft";
import {
  createProject,
  getProjectEnv,
  getProjectEnvLogs,
  listProjects,
  restartProjectEnv,
  startProjectEnv,
  stopProjectEnv,
} from "@/lib/api";
import {
  getProjectEnvBuildTask,
  getProjectEnvRuntimeStatus,
  normalizeProjectEnvBuildTask,
  normalizeProjectEnvRuntimeStatus,
  startProjectEnvBuild,
  validateProjectEnvImage,
} from "@/lib/config";
import { normalizeAppConfig, sanitizeConfigPatch } from "@/lib/config-api";
import {
  createProjectFolder,
  deleteProjectEntry,
  downloadProjectFile,
  fetchFileList,
  fileChangeAffectsPath,
  fileParentPath,
  formatFileSize,
  isImageFile,
  isMarkdownFile,
  joinFilePath,
  normalizeFileList,
  openFileEvents,
  parseFileEventFrame,
  renameProjectEntry,
  uploadProjectFiles,
  validateEntryName,
} from "@/lib/files";
import {
  normalizeProjectEnvLogs,
  normalizeProjectEnvState,
  PROJECT_ENV_STATUS_LABELS,
  projectEnvStatusLabel,
} from "@/lib/projects";

interface FetchCall {
  url: string;
  init?: RequestInit;
}

function stubFetch(payload: unknown, calls: FetchCall[], status = 200): void {
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(input), init });
    return new Response(JSON.stringify(payload), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof fetch;
}

function stubResponse(build: (input: RequestInfo | URL, init?: RequestInit) => Response, calls: FetchCall[]): void {
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(input), init });
    return build(input, init);
  }) as typeof fetch;
}

function parseUrl(raw: string): URL {
  return new URL(raw, "http://localhost");
}

function jsonBody(init: RequestInit | undefined): Record<string, unknown> {
  const body = init?.body;
  if (typeof body !== "string") throw new Error("expected JSON string body");
  return JSON.parse(body) as Record<string, unknown>;
}

test("file path helpers normalize and validate names", () => {
  assert.equal(joinFilePath("", "a.txt"), "a.txt");
  assert.equal(joinFilePath("docs/sub", "a.txt"), "docs/sub/a.txt");
  assert.equal(joinFilePath("docs/", "/a.txt"), "docs/a.txt");
  assert.equal(fileParentPath("docs/a.txt"), "docs");
  assert.equal(fileParentPath("a.txt"), "");
  assert.equal(isImageFile("logo.PNG"), true);
  assert.equal(isImageFile("archive.zip"), false);
  assert.equal(isMarkdownFile("README.md"), true);
  assert.equal(formatFileSize(1536), "1.5 KB");

  assert.match(validateEntryName("", "dir") ?? "", /请输入文件夹名称/);
  assert.match(validateEntryName("..", "file") ?? "", /不能为/);
  assert.match(validateEntryName("a/b", "file") ?? "", /斜杠/);
  assert.match(validateEntryName("a\\b", "dir") ?? "", /斜杠/);
  assert.equal(validateEntryName("reports", "dir"), null);
  assert.equal(validateEntryName("notes.txt", "file"), null);
});

test("normalizeFileList sorts directories first and rejects malformed entries", () => {
  const list = normalizeFileList({
    ok: true,
    project_id: "p1",
    project_name: "P",
    root: "/tmp/p",
    path: "",
    parent: null,
    entries: [
      { name: "b.txt", path: "b.txt", kind: "file", size: 12, modified_ms: 100, symlink: false },
      { name: "zdir", path: "zdir", kind: "dir", size: 0, modified_ms: 50, symlink: false },
      { name: "adir", path: "adir", kind: "dir", size: 0, modified_ms: 60, symlink: true },
      { name: "", path: "bad" },
      null,
    ],
  });
  assert.deepEqual(
    list.entries.map((entry) => entry.path),
    ["adir", "zdir", "b.txt"],
  );
  assert.equal(list.entries[0].symlink, true);
  assert.equal(list.entries[2].size, 12);
});

test("parseFileEventFrame parses hello/files_changed and fileChangeAffectsPath matches changes", () => {
  assert.equal(parseFileEventFrame(JSON.stringify({ type: "hello", project_id: "p1", debounce_ms: 500 })), null);
  const event = parseFileEventFrame(
    JSON.stringify({
      type: "files_changed",
      changes: [
        { path: "docs/readme.md", change: "modify" },
        { path: "/reports/", change: "delete" },
        { path: "docs/readme.md", change: "modify" },
      ],
      total: 3,
      truncated: false,
    }),
  );
  assert.ok(event);
  assert.deepEqual(event.changes, [
    { path: "docs/readme.md", change: "modify" },
    { path: "reports", change: "delete" },
  ]);
  assert.equal(event.total, 3);
  assert.equal(event.truncated, false);

  assert.equal(fileChangeAffectsPath(event, "docs/readme.md"), true);
  assert.equal(fileChangeAffectsPath(event, "reports/2026/a.txt"), true);
  assert.equal(fileChangeAffectsPath(event, "other.txt"), false);

  const truncated = parseFileEventFrame(
    JSON.stringify({ type: "files_changed", changes: [], total: 120, truncated: true }),
  );
  assert.ok(truncated);
  assert.equal(fileChangeAffectsPath(truncated, "anything.txt"), true);
  assert.equal(fileChangeAffectsPath(event, "docs"), false);

  const legacy = parseFileEventFrame(JSON.stringify({ paths: ["old.txt"] }));
  assert.deepEqual(legacy?.changes, [{ path: "old.txt", change: "change" }]);
  assert.equal(parseFileEventFrame(JSON.stringify({ type: "unknown_event" })), null);
  assert.equal(parseFileEventFrame("[DONE]"), null);
});

test("file APIs call the actual upload/download/mkdir/delete/rename endpoints", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    // list error becomes ApiError with backend message
    stubFetch({ error: "path not found: missing" }, calls, 404);
    await assert.rejects(
      () => fetchFileList("p1", "missing"),
      (error: Error & { status?: number }) => error.message.includes("path not found") && error.status === 404,
    );
    calls.length = 0;

    // upload: query path + project_id, files form field, partial failures still HTTP 200
    stubFetch(
      {
        ok: false,
        project_id: "p1",
        project_name: "P",
        root: "/tmp/p",
        path: "docs",
        uploaded: 1,
        failed: 1,
        files: [
          { name: "a.txt", ok: true, size: 5, path: "docs/a.txt", overwritten: false },
          { name: "b.txt", ok: false, error: "file too large" },
        ],
      },
      calls,
    );
    const files = [new File(["hello"], "a.txt"), new File(["x"], "b.txt")];
    const progress: number[] = [];
    const uploaded = await uploadProjectFiles("p1", "docs", files, { onProgress: (p) => progress.push(p) });
    assert.equal(calls.length, 1);
    const uploadUrl = parseUrl(calls[0].url);
    assert.equal(uploadUrl.pathname, "/api/files/upload");
    assert.equal(uploadUrl.searchParams.get("project_id"), "p1");
    assert.equal(uploadUrl.searchParams.get("path"), "docs");
    assert.equal(calls[0].init?.method, "POST");
    assert.ok(calls[0].init?.body instanceof FormData);
    assert.equal(uploaded.ok, false);
    assert.equal(uploaded.uploaded, 1);
    assert.equal(uploaded.failed, 1);
    assert.equal(uploaded.files[1].error, "file too large");
    assert.deepEqual(progress, [100]);

    stubFetch({ ok: true, project_id: "p1", path: "docs/new", kind: "dir" }, calls);
    const folder = await createProjectFolder("p1", "docs/new");
    assert.equal(folder.path, "docs/new");
    assert.equal(parseUrl(calls[1].url).pathname, "/api/files/mkdir");
    assert.deepEqual(jsonBody(calls[1].init), { project_id: "p1", path: "docs/new" });

    stubFetch({ ok: true, project_id: "p1", path: "docs/a.txt", kind: "file", deleted: true }, calls);
    const deleted = await deleteProjectEntry("p1", "docs/a.txt");
    assert.equal(deleted.deleted, true);
    const deleteUrl = parseUrl(calls[2].url);
    assert.equal(deleteUrl.pathname, "/api/files");
    assert.equal(deleteUrl.searchParams.get("project_id"), "p1");
    assert.equal(deleteUrl.searchParams.get("path"), "docs/a.txt");
    assert.equal(deleteUrl.searchParams.get("confirm"), "true");
    assert.equal(calls[2].init?.method, "DELETE");

    stubFetch({ ok: true, path: "docs/b.txt" }, calls);
    await renameProjectEntry("p1", "docs/a.txt", "b.txt");
    assert.equal(parseUrl(calls[3].url).pathname, "/api/files/rename");
    assert.deepEqual(jsonBody(calls[3].init), { project_id: "p1", path: "docs/a.txt", new_name: "b.txt" });

    stubResponse(
      () =>
        new Response("hello world", {
          status: 200,
          headers: {
            "Content-Type": "application/octet-stream",
            "Content-Disposition": 'attachment; filename="a.txt"',
          },
        }),
      calls,
    );
    const download = await downloadProjectFile("p1", "docs/a.txt");
    assert.equal(download.filename, "a.txt");
    assert.equal(await download.blob.text(), "hello world");
    const downloadUrl = parseUrl(calls[4].url);
    assert.equal(downloadUrl.pathname, "/api/files/download");
    assert.equal(downloadUrl.searchParams.get("path"), "docs/a.txt");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("openFileEvents connects to /api/files/events and dispatches change frames until disposed", () => {
  const originalEventSource = globalThis.EventSource;
  const originalWindow = (globalThis as { window?: unknown }).window;
  const instances: Array<{
    url: string;
    onmessage: ((event: { data: string }) => void) | null;
    closed: boolean;
  }> = [];
  class FakeEventSource {
    url: string;
    onopen: ((event: Event) => void) | null = null;
    onmessage: ((event: { data: string }) => void) | null = null;
    onerror: ((event: Event) => void) | null = null;
    readyState = 0;
    closed = false;
    constructor(url: string) {
      this.url = url;
      instances.push(this);
    }
    addEventListener() {
      // no named events
    }
    close() {
      this.closed = true;
    }
  }
  try {
    (globalThis as { window?: unknown }).window = {
      setTimeout,
      clearTimeout,
      location: { origin: "http://localhost" },
    };
    (globalThis as unknown as { EventSource: typeof EventSource }).EventSource = FakeEventSource as never;
    const seen: string[] = [];
    const dispose = openFileEvents("p1", { onEvent: (event) => seen.push(event.changes[0]?.path ?? "") });
    assert.equal(instances.length, 1);
    const url = parseUrl(instances[0].url);
    assert.equal(url.pathname, "/api/files/events");
    assert.equal(url.searchParams.get("project_id"), "p1");
    instances[0].onmessage?.({ data: JSON.stringify({ type: "hello", project_id: "p1" }) });
    instances[0].onmessage?.({
      data: JSON.stringify({ type: "files_changed", changes: [{ path: "x.txt", change: "create" }] }),
    });
    assert.deepEqual(seen, ["x.txt"]);
    dispose();
    assert.equal(instances[0].closed, true);
  } finally {
    (globalThis as unknown as { EventSource: typeof EventSource }).EventSource = originalEventSource;
    if (originalWindow === undefined) delete (globalThis as { window?: unknown }).window;
    else (globalThis as { window?: unknown }).window = originalWindow;
  }
});

test("project env state/logs normalizers cover all statuses and labels", () => {
  assert.deepEqual(PROJECT_ENV_STATUS_LABELS, {
    not_enabled: "未启用",
    creating: "创建中",
    running: "运行中",
    paused: "已暂停",
    failed: "失败",
    unavailable: "不可用",
  });
  assert.equal(projectEnvStatusLabel("paused"), "已暂停");
  assert.equal(projectEnvStatusLabel(null), "未知");

  const env = normalizeProjectEnvState({
    project_id: "p1",
    enabled: true,
    status: "running",
    reason: null,
    container_name: "oxsy-project-p1",
    last_executed_at_ms: 1_700_000_000_000,
  });
  assert.deepEqual(env, {
    project_id: "p1",
    enabled: true,
    status: "running",
    reason: null,
    container_name: "oxsy-project-p1",
    last_executed_at_ms: 1_700_000_000_000,
  });
  assert.equal(normalizeProjectEnvState({ status: "stopped" })?.status, "paused");
  assert.equal(normalizeProjectEnvState({ status: "not_enabled", enabled: false })?.enabled, false);
  assert.equal(normalizeProjectEnvState({ env: { status: "failed", reason: "boom" } })?.reason, "boom");
  assert.equal(normalizeProjectEnvState({ status: "weird" }), null);
  assert.equal(normalizeProjectEnvState(null), null);

  assert.deepEqual(
    normalizeProjectEnvLogs({ project_id: "p1", container_name: "c1", lines: ["one", "two"], count: 2 }),
    { project_id: "p1", container_name: "c1", lines: ["one", "two"], count: 2 },
  );
  assert.deepEqual(normalizeProjectEnvLogs({ lines: "a\nb" }).lines, ["a", "b"]);
});

test("project APIs parse project.env and call project env endpoints", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  const envPayload = {
    project_id: "p1",
    enabled: true,
    status: "running",
    reason: null,
    container_name: "oxsy-project-p1",
    last_executed_at_ms: 1000,
  };
  try {
    stubFetch({ projects: [{ id: "p1", name: "P1", env: envPayload }] }, calls);
    const projects = await listProjects();
    assert.equal(projects[0].env?.status, "running");

    stubFetch({ ok: true, project: { id: "p2", name: "P2", env: { ...envPayload, project_id: "p2" } } }, calls);
    const created = await createProject({ name: "P2", env_enabled: false });
    assert.equal(created.env?.project_id, "p2");
    assert.equal(parseUrl(calls[1].url).pathname, "/api/projects");
    assert.equal(jsonBody(calls[1].init).env_enabled, false);

    stubFetch(envPayload, calls);
    const fetched = await getProjectEnv("p1");
    assert.equal(fetched.container_name, "oxsy-project-p1");
    assert.equal(parseUrl(calls[2].url).pathname, "/api/projects/p1/env");

    stubFetch({ ok: true, env: { ...envPayload, status: "creating" } }, calls);
    const started = await startProjectEnv("p1");
    assert.equal(started.env.status, "creating");
    assert.equal(parseUrl(calls[3].url).pathname, "/api/projects/p1/env/start");
    assert.equal(calls[3].init?.method, "POST");

    stubFetch({ ok: true, env: { ...envPayload, status: "paused" } }, calls);
    const stopped = await stopProjectEnv("p1");
    assert.equal(stopped.env.status, "paused");
    assert.equal(parseUrl(calls[4].url).pathname, "/api/projects/p1/env/stop");

    stubFetch({ ok: true, env: { ...envPayload, status: "running" } }, calls);
    const restarted = await restartProjectEnv("p1");
    assert.equal(restarted.env.status, "running");
    assert.equal(parseUrl(calls[5].url).pathname, "/api/projects/p1/env/restart");

    stubFetch({ project_id: "p1", container_name: "c1", lines: ["log1"], count: 1 }, calls);
    const logs = await getProjectEnvLogs("p1");
    assert.deepEqual(logs.lines, ["log1"]);
    assert.equal(parseUrl(calls[6].url).pathname, "/api/projects/p1/env/logs");

    stubFetch({ error: "container unavailable" }, calls, 409);
    await assert.rejects(
      () => startProjectEnv("p1"),
      (error: Error & { status?: number }) => error.status === 409 && error.message.includes("unavailable"),
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("project env runtime status and build task APIs/normalizers", async () => {
  const originalFetch = globalThis.fetch;
  const calls: FetchCall[] = [];
  try {
    assert.deepEqual(
      normalizeProjectEnvRuntimeStatus({
        docker_available: false,
        reason: "docker not found",
        image: "oxsy-agent/project-env",
        image_built: false,
        enabled_projects: 2,
      }),
      {
        docker_available: false,
        reason: "docker not found",
        image: "oxsy-agent/project-env",
        image_built: false,
        enabled_projects: 2,
      },
    );
    assert.equal(normalizeProjectEnvRuntimeStatus({}).image, "oxsy-agent/project-env");

    const task = normalizeProjectEnvBuildTask({
      task_id: "build-1",
      status: "running",
      output: ["step 1", "step 2"],
      error: null,
      started_at_ms: 100,
      finished_at_ms: null,
    });
    assert.deepEqual(task, {
      task_id: "build-1",
      status: "running",
      output: ["step 1", "step 2"],
      error: null,
      started_at_ms: 100,
      finished_at_ms: null,
    });
    assert.equal(
      normalizeProjectEnvBuildTask({ task_id: "x", status: "success", output: "a\nb" })?.status,
      "succeeded",
    );
    assert.deepEqual(normalizeProjectEnvBuildTask({ task_id: "x", status: "error", output: "a\nb" })?.output, [
      "a",
      "b",
    ]);
    assert.equal(normalizeProjectEnvBuildTask({ status: "running" }), null);

    stubFetch(
      {
        docker_available: true,
        reason: null,
        image: "oxsy-agent/project-env",
        image_built: false,
        enabled_projects: 1,
      },
      calls,
    );
    const runtime = await getProjectEnvRuntimeStatus();
    assert.equal(runtime.docker_available, true);
    assert.equal(parseUrl(calls[0].url).pathname, "/api/project-env/status");

    stubFetch(
      { task_id: "b1", status: "running", output: [], error: null, started_at_ms: 1, finished_at_ms: null },
      calls,
      202,
    );
    const started = await startProjectEnvBuild();
    assert.equal(started.task_id, "b1");
    assert.equal(parseUrl(calls[1].url).pathname, "/api/project-env/build");
    assert.equal(calls[1].init?.method, "POST");

    stubFetch(
      { task_id: "b1", status: "succeeded", output: ["done"], error: null, started_at_ms: 1, finished_at_ms: 2 },
      calls,
    );
    const progress = await getProjectEnvBuildTask("b1");
    assert.equal(progress.status, "succeeded");
    assert.equal(parseUrl(calls[2].url).pathname, "/api/project-env/build/b1");

    stubFetch({ error: "build already running" }, calls, 409);
    await assert.rejects(() => startProjectEnvBuild(), /build already running/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("project env config fields normalize with defaults and pass through config patches", () => {
  const defaults = normalizeAppConfig({});
  assert.equal(defaults.project_env_enabled, true);
  assert.equal(defaults.project_env_image, "oxsy-agent/project-env");
  assert.equal(defaults.project_env_idle_minutes, 30);

  const configured = normalizeAppConfig({
    project_env_enabled: false,
    project_env_image: " custom/image ",
    project_env_idle_minutes: 0,
  });
  assert.equal(configured.project_env_enabled, false);
  assert.equal(configured.project_env_image, "custom/image");
  assert.equal(configured.project_env_idle_minutes, 0);

  const invalid = normalizeAppConfig({ project_env_idle_minutes: -1, project_env_image: "   " });
  assert.equal(invalid.project_env_idle_minutes, 30);
  assert.equal(invalid.project_env_image, "oxsy-agent/project-env");

  assert.deepEqual(
    sanitizeConfigPatch({
      project_env_enabled: false,
      project_env_image: "img",
      project_env_idle_minutes: 15,
    }),
    { project_env_enabled: false, project_env_image: "img", project_env_idle_minutes: 15 },
  );

  // Frontend mirrors the backend image rule: non-empty after trim, no whitespace/control chars.
  assert.equal(validateProjectEnvImage("oxsy-agent/project-env"), null);
  assert.equal(validateProjectEnvImage(" custom/image:v1 "), null);
  assert.equal(validateProjectEnvImage(""), "镜像名称不能为空");
  assert.equal(validateProjectEnvImage("   "), "镜像名称不能为空");
  for (const bad of ["bad image", "bad\timage", "bad\nimage", "bad\u0007image", "bad\u0085image", "bad\u3000image"]) {
    assert.equal(validateProjectEnvImage(bad), "镜像名称不能包含空白或控制字符", JSON.stringify(bad));
  }
  assert.match(
    mapBackendConfigErrorToFields("project_env_image must be a non-empty image name without whitespace")
      .project_env_image ?? "",
    /^镜像名称：/,
  );
  assert.deepEqual(mapBackendConfigErrorToFields("project_env_image is invalid"), {
    project_env_image: "镜像名称：is invalid",
  });
});
