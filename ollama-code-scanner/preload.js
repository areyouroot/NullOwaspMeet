const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("scannerApi", {
  loadConfig: () => ipcRenderer.invoke("config:load"),
  pickFolder: () => ipcRenderer.invoke("dialog:pick-folder"),
  pickFile: () => ipcRenderer.invoke("dialog:pick-file"),
  startScan: (options) => ipcRenderer.invoke("scan:start", options),
  openReport: (filePath) => ipcRenderer.invoke("report:open", filePath),
  onScanEvent: (callback) => {
    const handler = (_event, data) => callback(data);
    ipcRenderer.on("scan:event", handler);
    return () => ipcRenderer.removeListener("scan:event", handler);
  },
});
