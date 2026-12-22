const { app, BrowserWindow, shell } = require("electron");
const fs = require("fs");
const path = require("path");

function getLiveUrl() {
  try {
    const cfgPath = path.join(__dirname, "../www/config.js");
    const txt = fs.readFileSync(cfgPath, "utf8");
    const m = txt.match(/API_BASE\s*:\s*["'](https:\/\/[^"']+)["']/);
    return m ? m[1].replace(/\/$/, "") : "";
  } catch {
    return "";
  }
}

function createWindow() {
  const win = new BrowserWindow({
    width: 1120,
    height: 760,
    minWidth: 420,
    minHeight: 560,
    autoHideMenuBar: true,
    backgroundColor: "#f3f6fa",
    title: "Vault21",
    icon: path.join(__dirname, "../www/assets/logo.png"),
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true
    }
  });

  // Open external links in default system browser
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https?:\/\//.test(url)) {
      shell.openExternal(url);
      return { action: "deny" };
    }
    return { action: "allow" };
  });

  const liveUrl = getLiveUrl();
  const localFile = path.join(__dirname, "../www/index.html");

  if (liveUrl) {
    win.loadURL(liveUrl).catch(() => win.loadFile(localFile));
    win.webContents.once("did-fail-load", () => {
      win.loadFile(localFile);
    });
  } else {
    win.loadFile(localFile);
  }
}

app.whenReady().then(() => {
  createWindow();
  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") app.quit();
});
