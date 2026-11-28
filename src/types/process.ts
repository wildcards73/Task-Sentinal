/**
 * Process and Baseline Types for TaskSentinel
 */

export type ProcessVerificationStatus =
  | 'VERIFIED_MICROSOFT' // Exact canonical path & legitimate Microsoft signature
  | 'VERIFIED_VENDOR'    // Trusted 3rd party vendor (Google, Apple, NVIDIA, Discord, etc.)
  | 'CRITICAL_MASQUERADE'// Critical: Mimicking a known Microsoft name from an unauthorized folder (e.g., AppData, Temp)
  | 'CRITICAL_TYPOSQUAT' // Critical: Typo-squatting a known binary (e.g. svch0st.exe, csrs.exe)
  | 'UNKNOWN_PROCESS'    // Not found in baseline or custom allowlist
  | 'CUSTOM_ALLOWED'     // Explicitly whitelisted by user
  | 'TERMINATED'         // Process has been killed/quarantined
  | 'SUSPENDED';         // Process execution suspended

export type RiskLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'SAFE';

export interface ProcessItem {
  id: string; // unique internal key
  pid: number;
  name: string; // e.g. "svchost.exe"
  path: string; // e.g. "C:\Windows\System32\svchost.exe"
  commandLine: string;
  memoryMb: number;
  cpuPercent: number;
  threads: number;
  user: string; // "NT AUTHORITY\SYSTEM", "DESKTOP\User", "LOCAL SERVICE"
  company: string; // "Microsoft Corporation", "Google LLC", "Unknown / Unsigned"
  signatureStatus: 'VALID_MICROSOFT' | 'VALID_TRUSTED_VENDOR' | 'UNSIGNED' | 'INVALID_SIGNATURE' | 'SELF_SIGNED';
  parentPid?: number;
  parentName?: string;
  hashSha256?: string;
  startTime: string;
  verificationStatus: ProcessVerificationStatus;
  riskLevel: RiskLevel;
  riskDetails: string;
  isCoreSystemBinary?: boolean; // If true, terminating it will destabilize Windows (BSOD protection)
  autoTerminateCandidate?: boolean;
}

export interface MicrosoftKnownBinary {
  name: string;
  canonicalPaths: string[];
  expectedCompany: string;
  description: string;
  isProtectedCore: boolean; // Do not kill (causes BSOD)
  allowedParentNames?: string[];
  riskIfOutsideCanonicalPath: 'CRITICAL' | 'HIGH';
  typicalMemoryRangeMb?: [number, number];
  category: 'KERNEL_CORE' | 'SUBSYSTEM' | 'SYSTEM_SERVICE' | 'SHELL_DESKTOP' | 'SECURITY' | 'UTILITY';
}

export type AutoTerminationMode =
  | 'PROMPT'              // Ask user interactive confirmation for each unknown process
  | 'HEURISTIC_AUTO_KILL' // Automatically kill high/critical risk (masquerades, malware patterns) & prompt for normal unknowns
  | 'STRICT_AUTO_KILL'    // Automatically kill any unknown/unverified process immediately
  | 'AUDIT_ONLY';         // Passive monitor - record only

export type QuarantineIsolationMode =
  | 'VAULT_ISOLATION'             // Move to vault, append .tsquarantine, Deny Execute ACL (Golden Baseline)
  | 'SOFT_SUSPEND'                // Suspend all threads without moving files
  | 'PROCESS_TERMINATION_ONLY';   // Terminate PID only

export interface QuarantinePolicySettings {
  enabled: boolean;
  isolationMode: QuarantineIsolationMode;
  vaultDirectory: string; // e.g. "C:\\ProgramData\\TaskSentinel\\Vault"
  autoQuarantinePaths: string[]; // e.g. ["\\appdata\\local\\temp", "\\appdata\\roaming", "\\users\\public", "\\downloads"]
  requirePromptForProgramFiles: boolean; // Protect C:\Program Files
  antiBsodHardLock: boolean; // Absolute immunity for Session 0 Windows kernel
  retentionDays: number; // 30-Day TTL
  maxVaultSizeMb: number; // 1024 MB (1 GB)
  maxSingleFileSizeMb: number; // 250 MB
  isGoldenBaseline: boolean;
}

export interface AutoTerminationPolicy {
  mode: AutoTerminationMode;
  promptOnUnknown: boolean;
  protectWindowsCore: boolean; // Prevent terminating smss, csrss, wininit, lsass, etc.
  killMasqueradesInstantly: boolean; // Instantly terminate binaries mimicking Microsoft names in wrong paths
  killUnsignedFromTemp: boolean; // Instantly kill unsigned .exe launched from %TEMP% or AppData
  allowedPaths: string[]; // e.g. "C:\Program Files\", "C:\Program Files (x86)\"
  customWhitelist: string[]; // Process names or hashes explicitly approved
  customBlacklist: string[]; // Process names or hashes permanently blocked
  quarantine: QuarantinePolicySettings; // Golden Baseline quarantine configuration
}

export interface TerminationLogEntry {
  id: string;
  timestamp: string;
  pid: number;
  processName: string;
  path: string;
  reason: string;
  statusBefore: ProcessVerificationStatus;
  trigger: 'USER_INTERACTIVE_PROMPT' | 'POLICY_STRICT_KILL' | 'POLICY_HEURISTIC_KILL' | 'USER_MANUAL_KILL';
  restorable: boolean;
  notes?: string;
  // Golden Baseline Quarantine Vault properties
  status: 'QUARANTINED' | 'RESTORED' | 'PURGED';
  vaultPath?: string;
  fileSizeBytes?: number;
  sha256?: string;
  expiresAt: string; // 30 days ISO date
  aclRestricted: boolean;
  isolationMode: QuarantineIsolationMode;
}

export interface GeminiProcessAnalysis {
  analyzedAt: string;
  processName: string;
  riskScore: number; // 0 - 100
  classification: 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS' | 'ANOMALOUS';
  isMasquerading: boolean;
  summary: string;
  threatDetails: string[];
  mitreAttAndCkTechniques: string[];
  microsoftDocumentationNotes: string;
  recommendation: 'TERMINATE_IMMEDIATELY' | 'ALLOW_AND_WHITELIST' | 'QUARANTINE_FOR_INSPECTION' | 'IGNORE';
}
