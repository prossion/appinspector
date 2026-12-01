export type Severity='info'|'low'|'medium'|'high'|'critical';
export type FrameworkType='flutter'|'native_android'|'react_native'|'unity'|'cordova'|'xamarin'|'unknown';
export interface Evidence { file:string; line?:number; excerpt:string }
export interface Finding { id:string; title:string; description:string; severity:Severity; confidence:number; evidence:Evidence[]; category:string }
export interface FrameworkDetection { framework:FrameworkType; confidence:number; evidence:Evidence[] }
export interface ApkMetadata { packageName:string; versionName:string; versionCode:string; minSdk:string; targetSdk:string; size:number; dexCount:number; architectures:string[]; permissions:string[]; nativeLibraries:number; signature?:string }
export interface ProjectSummary { id:string; name:string; apkName:string; createdAt:string; updatedAt:string; status:'ready'|'analyzing'|'failed'; framework?:FrameworkType; findingCount:number; workspacePath:string }
export interface FileNode { name:string; path:string; kind:'file'|'directory'; size?:number; children?:FileNode[] }
export interface AnalysisProject extends ProjectSummary { metadata:ApkMetadata; frameworkDetection:FrameworkDetection; findings:Finding[]; files:FileNode[] }
export interface ProgressEvent { projectId:string; stage:string; progress:number; message:string; state:'running'|'complete'|'failed' }
export interface SearchResult { file:string; line:number; excerpt:string; matched:string }
export interface OurAppProfile { appName:string; platforms:string; architecture:string; printing:string; backend:string; monetization:string; analytics:string; firebase:string; constraints:string; priorities:string }
export interface AiEvidencePackResult { path:string; files:string[] }
