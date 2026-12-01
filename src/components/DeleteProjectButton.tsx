import { useState } from 'react';
import { createPortal } from 'react-dom';
import { useQueryClient } from '@tanstack/react-query';
import { LoaderCircle,Trash2 } from 'lucide-react';
import { backend } from '../services/backend';
import { useAppStore } from '../store/appStore';

export function DeleteProjectButton({id,name,className=''}:{id:string;name:string;className?:string}) {
  const qc=useQueryClient(),[busy,setBusy]=useState(false),active=useAppStore(s=>s.active),setActive=useAppStore(s=>s.setActive);
  const remove=async(e:React.MouseEvent)=>{e.stopPropagation();if(!window.confirm(`Delete “${name}” and all of its locally extracted files? This cannot be undone.`))return;setBusy(true);await new Promise<void>(resolve=>requestAnimationFrame(()=>resolve()));try{await backend.deleteProject(id);if(active?.id===id)setActive(undefined);await qc.invalidateQueries({queryKey:['projects']})}catch(error){window.alert(error instanceof Error?error.message:String(error))}finally{setBusy(false)}};
  return <><button type="button" disabled={busy} onMouseDown={e=>e.stopPropagation()} onClick={remove} title="Delete project" aria-label={`Delete ${name}`} className={`grid h-8 w-8 place-items-center rounded-md text-muted hover:bg-rose-500/10 hover:text-rose-400 disabled:opacity-40 ${className}`}><Trash2 size={15}/></button>{busy&&createPortal(<div className="fixed inset-0 z-[9999] grid place-items-center bg-black/80 backdrop-blur-sm" role="alert" aria-live="assertive" aria-busy="true"><div className="w-80 rounded-2xl border border-line bg-panel p-7 text-center shadow-2xl"><LoaderCircle size={32} className="mx-auto animate-spin text-brand"/><h2 className="mt-5 text-base font-semibold">Deleting project</h2><p className="mt-2 truncate text-xs text-muted" title={name}>{name}</p><p className="mt-4 text-[11px] leading-relaxed text-muted">Removing decompiled sources, extracted APK contents, and analysis artifacts. Large projects can take a while.</p><div className="mt-5 h-1 overflow-hidden rounded-full bg-raised"><div className="h-full w-1/3 animate-pulse rounded-full bg-brand"/></div></div></div>,document.body)}</>
}
