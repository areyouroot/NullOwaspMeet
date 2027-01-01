const path = require("path");
const { app, BrowserWindow, ipcMain, dialog, shell } = require("electron");
const { runScan, loadEnvConfig } = require("./scanner");

let mainWindow = null;

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1140,
    height: 840,
    minWidth: 900,
    minHeight: 680,
    title: "Ollama Code Scanner - OWASP Top 10 LLM Security",
    backgroundColor: "#0f172a",
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });

  mainWindow.loadFile(path.join(__dirname, "renderer", "index.html"));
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

ipcMain.handle("config:load", () => {
  return loadEnvConfig();
});

ipcMain.handle("dialog:pick-folder", async () => {
  const res = await dialog.showOpenDialog(mainWindow, {
    title: "Select Folder to Scan",
    properties: ["openDirectory"],
  });
  return res.canceled ? null : res.filePaths[0];
});

ipcMain.handle("dialog:pick-file", async () => {
  const res = await dialog.showOpenDialog(mainWindow, {
    title: "Select File to Scan",
    properties: ["openFile"],
  });
  return res.canceled ? null : res.filePaths[0];
});

ipcMain.handle("scan:start", async (_event, options) => {
  return await runScan(options, (evt) => {
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send("scan:event", evt);
    }
  });
});

ipcMain.handle("report:open", async (_event, filePath) => {
  if (filePath) {
    await shell.openPath(filePath);
  }
});
