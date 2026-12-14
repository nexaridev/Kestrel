import { contextBridge, ipcRenderer, webUtils } from 'electron';
const channels=new Set(['network','archive','logs','callgraph','refine','analysis-project','about','window','open','initial','inspect','view','symbols','search','save','check','build','extract','tool','workspace','preferences']);
contextBridge.exposeInMainWorld('kestrel',{
 request:(channel:string,payload?:unknown)=>{if(!channels.has(channel))throw new Error('Unknown channel');return ipcRenderer.invoke(channel,payload);},
 drop:(file:File)=>ipcRenderer.invoke('open',{path:webUtils.getPathForFile(file)})
});
