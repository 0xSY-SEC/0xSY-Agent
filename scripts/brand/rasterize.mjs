// EMonkey Agent 品牌资产光栅化：单窗口一次渲染全部尺寸，nativeImage.crop 裁切。
// 背景：本机（VDI/软件渲染）第二个离屏窗口必挂死，连续创建窗口不可用，故收敛为单次渲染。
// 用法（用仓库内 electron 运行）：
//   electron scripts/brand/rasterize.mjs <svgFile> <outDir> <size...>
//   electron scripts/brand/rasterize.mjs --html <htmlFile> <outFile> <w> <h>
import { app, BrowserWindow, nativeImage } from "electron";
import fs from "node:fs";
import path from "node:path";

app.disableHardwareAcceleration();

const args = process.argv.slice(2);

function paintOnce(htmlPath, width, height) {
  return new Promise((resolve, reject) => {
    const win = new BrowserWindow({
      show: false,
      width,
      height,
      useContentSize: true,
      frame: false,
      webPreferences: { offscreen: true },
    });
    let latest = null;
    win.webContents.on("paint", (_e, _dirty, image) => {
      latest = image;
    });
    const fail = setTimeout(() => {
      reject(new Error(`paint 超时 ${width}x${height}`));
      app.exit(1);
    }, 15000);
    win.loadFile(htmlPath).catch((error) => {
      clearTimeout(fail);
      reject(error);
    });
    const started = Date.now();
    const settle = setInterval(() => {
      if (latest && Date.now() - started > 700) {
        clearInterval(settle);
        clearTimeout(fail);
        const size = latest.getSize();
        // paint 帧可能带 DPR 缩放，crop 时换算回布局像素。
        resolve({ image: latest, scale: size.width / width });
        if (!win.isDestroyed()) win.destroy();
      }
    }, 100);
  });
}

app.whenReady().then(async () => {
  const tmpHtml = path.join(process.cwd(), "scripts", "brand", "out", "_render.html");
  try {
    if (args[0] === "--html") {
      const [, htmlFile, outFile, w, h] = args;
      // loadFile 相对路径以主脚本目录解析，必须转绝对路径。
      const { image, scale } = await paintOnce(path.resolve(htmlFile), Number(w), Number(h));
      const png = (scale === 1 ? image : image.resize({ width: Number(w), height: Number(h) })).toPNG();
      fs.mkdirSync(path.dirname(outFile), { recursive: true });
      fs.writeFileSync(outFile, png);
      console.log("wrote", outFile, png.length, "bytes");
      return;
    }
    const [svgFile, outDir, ...sizeArgs] = args;
    const sizes = sizeArgs.map(Number);
    const svg = fs.readFileSync(svgFile, "utf8");
    fs.mkdirSync(outDir, { recursive: true });
    const width = Math.max(...sizes);
    const rows = sizes
      .map((s) => `<div style="height:${s}px;line-height:0"><svg width="${s}" height="${s}" viewBox="0 0 1024 1024" xmlns="http://www.w3.org/2000/svg">${svg.replace(/^<svg[^>]*>|<\/svg>$/g, "")}</svg></div>`)
      .join("");
    fs.writeFileSync(
      tmpHtml,
      `<!doctype html><style>html,body{margin:0;padding:0;background:transparent}div{display:block;width:${width}px}</style>${rows}`,
    );
    const totalHeight = sizes.reduce((n, s) => n + s, 0);
    const { image, scale } = await paintOnce(tmpHtml, width, totalHeight);
    let y = 0;
    for (const s of sizes) {
      const cell = image.crop({ x: 0, y: Math.round(y * scale), width: Math.round(s * scale), height: Math.round(s * scale) });
      const png = (scale === 1 ? cell : cell.resize({ width: s, height: s })).toPNG();
      const out = path.join(outDir, `emonkey-${s}.png`);
      fs.writeFileSync(out, png);
      console.log("wrote", out, png.length, "bytes");
      y += s;
    }
  } catch (error) {
    console.error("rasterize failed:", error && error.message ? error.message : error);
    process.exitCode = 1;
  } finally {
    try {
      fs.rmSync(tmpHtml, { force: true });
    } catch {
      /* 忽略清理失败 */
    }
    app.quit();
  }
});
