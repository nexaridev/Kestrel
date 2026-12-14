import React,{useState,useEffect,useContext} from 'react';
import {Terminal,ArrowUpRight} from 'lucide-react';
import {PreferencesContext} from './Preferences';
const request=(data:any)=>(window as any).kestrel.request('network',data);
const descriptions:Record<string,string>={dbhound:'Open the DBHound interactive menu.',nmap:'Network discovery and port scanning.',sqlmap:'SQL injection testing.',subfinder:'Passive subdomain discovery.',naabu:'Port discovery.',xsstrike:'XSS testing.'};
export default function NetworkHound(){
 const {values:prefs}=useContext(PreferencesContext),[tools,setTools]=useState<any[]>([]),[busy,setBusy]=useState(''),[message,setMessage]=useState('');
 const refresh=()=>request({action:'status'}).then(setTools).catch((e:any)=>setMessage(String(e)));
 useEffect(()=>{refresh();},[]);
 const launch=async(tool:string)=>{setBusy(tool);setMessage('');try{const r=await request({action:'launch',tool});if(!r.canceled)setMessage('Opened '+tool+' in Windows Console.');}catch(e){setMessage(String(e));}finally{setBusy('');}};
 return <div className="network-launcher"><header><div><h1>Network Hound</h1><p>Launch a tool in Windows Console.</p></div><button onClick={refresh}>Refresh</button></header><div className="network-launch-buttons">{tools.filter(t=>t.installed||prefs['network.showUnavailable']).map(t=><button key={t.tool} disabled={Boolean(busy)} onClick={()=>t.installed?launch(t.tool):request({action:'install-nmap'}).catch((e:any)=>setMessage(String(e)))}><Terminal size={18}/><span><strong>{t.tool==='dbhound'?'DBHound':t.tool}</strong>{prefs['network.showDescriptions']&&<small>{descriptions[t.tool]}</small>}</span><span>{!t.installed?'Install…':<ArrowUpRight size={16}/>}</span></button>)}</div>{message&&<p role="status">{message}</p>}</div>;
}
