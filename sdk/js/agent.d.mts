// SPDX-License-Identifier: Apache-2.0
export type Language = 'python' | 'javascript' | 'shell';
export type Profile = 'restricted' | 'offline' | 'data-analysis' | 'code-execution' | 'plugin-execution' | 'internal-api' | 'development' | 'custom';
export interface Limits {cpuMillis?:number;memoryMiB?:number;diskMiB?:number;processes?:number;timeoutMs?:number;outputBytes?:number}
export interface Plan {language:Language;profile?:Profile;limits?:Limits;imageDigest?:string}
export interface Task extends Plan {program:string;inputs?:Array<{name:string;base64:string}>}
export interface Request extends Task {requestId:string}
export type Document = Record<string,unknown>;
export interface Receipt extends Document {
 schema:'sandbox.agent.receipt/v1'; requestId:string; workloadType:'ai-agent'; phase:string;
 success:boolean|null; failure:string|null; exitCode:number|null;
}
export interface Result {receipt:Receipt;duplicate:boolean;outputBase64?:string}
export declare function job(options:Task & {requestId?:string}):Request;
export declare class AgentError extends Error {readonly code:string;readonly status:number}
export declare class Agent {
 constructor(socket:string);
 identity():Promise<Document>;
 profiles():Promise<{profiles:Document[]}>;
 plan(options:Plan | Request):Promise<{policy:Document;policyDigest:string;changes:Document[]}>;
 run(options:Request,opts?:{signal?:AbortSignal}):Promise<Result>;
 receipt(id:string):Promise<Receipt>;
 receipts(before?:number):Promise<{rows:Array<{cursor:number;receipt:Receipt}>}>;
 report(after?:number):Promise<Document>;
 audit(after?:number):Promise<{rows:Document[]}>;
}
