import { create } from 'zustand';
import type { AnalysisProject,ProgressEvent } from '../types';
interface State{active?:AnalysisProject;progress?:ProgressEvent;selectedPath?:string;openFiles:string[];setActive:(p?:AnalysisProject)=>void;setProgress:(p?:ProgressEvent)=>void;openFile:(p:string)=>void;closeFile:(p:string)=>void}
export const useAppStore=create<State>((set)=>({openFiles:[],setActive:(active)=>set({active,openFiles:[],selectedPath:undefined}),setProgress:(progress)=>set({progress}),openFile:(selectedPath)=>set(s=>({selectedPath,openFiles:s.openFiles.includes(selectedPath)?s.openFiles:[...s.openFiles,selectedPath]})),closeFile:(path)=>set(s=>({openFiles:s.openFiles.filter(x=>x!==path),selectedPath:s.selectedPath===path?undefined:s.selectedPath}))}));
