import { useEffect,useRef,useState } from 'react';
import { FileArchive,UploadCloud } from 'lucide-react';
import { getCurrentWebviewWindow } from '@tauri-apps/api/webviewWindow';

export function DropZone({onFile,busy}:{onFile:(path:string)=>void;busy:boolean}){
  const [over,setOver]=useState(false);
  const onFileRef=useRef(onFile);
  const busyRef=useRef(busy);
  const lastDropRef=useRef<{path:string;at:number}|undefined>(undefined);
  onFileRef.current=onFile;
  busyRef.current=busy;
  const supported=(path:string)=>/\.(apk|xapk)$/i.test(path);
  const deliver=(path:string)=>{
    const now=Date.now(),last=lastDropRef.current;
    if(busyRef.current||(last?.path===path&&now-last.at<2_000))return;
    lastDropRef.current={path,at:now};
    onFileRef.current(path);
  };

  useEffect(()=>{
    if(!('__TAURI_INTERNALS__' in window))return;
    let disposed=false,off:(()=>void)|undefined;
    getCurrentWebviewWindow().onDragDropEvent(event=>{
      if(event.payload.type==='over')setOver(true);
      if(event.payload.type==='leave')setOver(false);
      if(event.payload.type==='drop'){
        setOver(false);
        const packagePath=event.payload.paths.find(supported);
        if(packagePath)deliver(packagePath);
      }
    }).then(unlisten=>{
      if(disposed)unlisten();else off=unlisten;
    }).catch(()=>{});
    return()=>{disposed=true;off?.()};
  },[]);

  return <div onDragOver={event=>{event.preventDefault();setOver(true)}} onDragLeave={()=>setOver(false)} onDrop={event=>{event.preventDefault();setOver(false);const file=event.dataTransfer.files[0] as File&{path?:string};if(file&&supported(file.name)&&file.path)deliver(file.path)}} className={`relative overflow-hidden rounded-2xl border border-dashed p-10 text-center transition ${over?'border-brand bg-brand/10':'border-line bg-raised/45 hover:border-muted'}`}><div className="absolute inset-0 bg-[radial-gradient(circle_at_50%_0%,rgba(124,109,242,.12),transparent_45%)]"/><div className="relative"><div className="mx-auto mb-4 h-14 w-14 rounded-2xl border border-line bg-panel flex items-center justify-center text-brand shadow-glow">{busy?<FileArchive className="animate-pulse"/>:<UploadCloud/>}</div><h3 className="font-semibold">{busy?'Analyzing package…':'Drop an Android package'}</h3><p className="text-sm text-muted mt-2">APK and XAPK files stay on your machine and are analyzed statically.</p><div className="mt-5 flex justify-center gap-2 text-xs text-muted"><span className="rounded-md border border-line bg-panel px-2 py-1">.apk</span><span className="rounded-md border border-line bg-panel px-2 py-1">.xapk</span></div></div></div>;
}
