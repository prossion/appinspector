import { useState } from 'react';
import { CheckCircle2,Save } from 'lucide-react';
import { loadOurAppProfile,saveOurAppProfile } from '../services/ourAppProfile';
import type { OurAppProfile } from '../types';

const fields:Array<{key:keyof OurAppProfile;label:string;hint:string}>=[
  {key:'appName',label:'Application name',hint:'Name used in comparison reports'},
  {key:'platforms',label:'Platforms',hint:'iOS, Android, supported OS versions'},
  {key:'architecture',label:'Architecture',hint:'Flutter structure, state management, native bridges'},
  {key:'printing',label:'Printing',hint:'AirPrint discovery, connection, capabilities, failures, duplex'},
  {key:'backend',label:'Backend',hint:'PDF conversion, APIs, authentication, retention, offline behavior'},
  {key:'monetization',label:'Monetization',hint:'Adapty products, subscriptions, paywalls'},
  {key:'analytics',label:'Analytics',hint:'Amplitude events, funnels, attribution'},
  {key:'firebase',label:'Firebase',hint:'List the Firebase products actually enabled'},
  {key:'constraints',label:'Constraints',hint:'Privacy, cost, architecture, deadlines, compatibility'},
  {key:'priorities',label:'Product priorities',hint:'What improvements matter most'},
];
export function OurAppProfileEditor(){const [profile,setProfile]=useState(loadOurAppProfile),[saved,setSaved]=useState(false);const update=(key:keyof OurAppProfile,value:string)=>{setProfile(current=>({...current,[key]:value}));setSaved(false)};return <section className="mt-5 rounded-xl border border-line bg-panel overflow-hidden"><div className="section-title">OUR APP COMPARISON BASELINE</div><div className="p-5"><p className="text-xs leading-relaxed text-muted max-w-3xl">This local profile is included in AI evidence exports. Add implementation detail—the comparison quality cannot exceed the baseline information supplied here.</p><div className="mt-5 grid grid-cols-2 gap-3">{fields.map(field=><label key={field.key} className={field.key==='printing'||field.key==='backend'||field.key==='constraints'||field.key==='priorities'?'col-span-2':''}><span className="text-xs font-medium">{field.label}</span><span className="ml-2 text-[10px] text-muted">{field.hint}</span><textarea value={profile[field.key]} onChange={event=>update(field.key,event.target.value)} rows={field.key==='printing'||field.key==='backend'?4:2} className="mt-2 w-full resize-y rounded-lg border border-line bg-raised p-3 text-xs leading-relaxed outline-none focus:border-brand"/></label>)}</div><div className="mt-4 flex items-center justify-between"><span className="text-[10px] text-muted">Stored locally in this AppInspector installation. It is never uploaded automatically.</span><button className="action flex items-center gap-2" onClick={()=>{saveOurAppProfile(profile);setSaved(true)}}>{saved?<CheckCircle2 size={14}/>:<Save size={14}/>} {saved?'Saved':'Save profile'}</button></div></div></section>}
