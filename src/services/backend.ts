import { invoke } from '@tauri-apps/api/core';
import type { AiEvidencePackResult,AnalysisProject,OurAppProfile,ProjectSummary,SearchResult } from '../types';
const desktop=()=>typeof window!=='undefined'&&'__TAURI_INTERNALS__' in window;
const demo:ProjectSummary[]=[];
export const backend={
 listProjects:async():Promise<ProjectSummary[]>=>desktop()?invoke('list_projects'):demo,
 analyzeApk:async(path:string,ghidraEnabled=false):Promise<AnalysisProject>=>{if(!desktop()) throw new Error('APK analysis requires the Tauri desktop runtime.');return invoke('analyze_apk',{apkPath:path,ghidraEnabled});},
 openProject:async(id:string):Promise<AnalysisProject>=>invoke('open_project',{projectId:id}),
 deleteProject:async(id:string):Promise<void>=>invoke('delete_project',{projectId:id}),
 readSource:async(projectId:string,path:string):Promise<string>=>invoke('read_source_file',{projectId,path}),
 searchProject:async(projectId:string,query:string):Promise<SearchResult[]>=>invoke('search_project',{projectId,query}),
 exportAiEvidencePack:async(projectId:string,profile:OurAppProfile):Promise<AiEvidencePackResult>=>invoke('export_ai_evidence_pack',{projectId,profile}),
 toolStatus:async():Promise<Record<string,string>>=>desktop()?invoke('tool_status'):({jadx:'Desktop only',apktool:'Desktop only'}),
};
