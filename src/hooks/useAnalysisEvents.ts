import { useEffect } from 'react';
import { listen } from '@tauri-apps/api/event';
import { useAppStore } from '../store/appStore';
import type { ProgressEvent } from '../types';
export function useAnalysisEvents(){const setProgress=useAppStore(s=>s.setProgress);useEffect(()=>{let off:(()=>void)|undefined;listen<ProgressEvent>('analysis-progress',e=>setProgress(e.payload)).then(x=>off=x).catch(()=>{});return()=>off?.();},[setProgress]);}
