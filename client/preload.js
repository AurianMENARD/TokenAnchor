// Bridge between the page and the main process: the page gets these 5 functions, nothing else
// (no Node, no file access, no token).
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('api', {
  session: () => ipcRenderer.invoke('session'),
  login: (user, password) => ipcRenderer.invoke('login', user, password),
  messages: () => ipcRenderer.invoke('messages'),
  send: (text) => ipcRenderer.invoke('send', text),
  logout: () => ipcRenderer.invoke('logout'),
});
