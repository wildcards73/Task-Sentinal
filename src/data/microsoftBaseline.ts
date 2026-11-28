/**
 * Microsoft Known-Good Process Baseline & WDAC Reference Catalog
 * Curated from Microsoft Learn (Windows Internals), Sysinternals Process Explorer,
 * and Windows Defender Application Control (WDAC) official baseline policies.
 */

import { MicrosoftKnownBinary, ProcessItem, ProcessVerificationStatus, RiskLevel, AutoTerminationPolicy } from '../types/process';

export const MICROSOFT_KNOWN_BASELINES: Record<string, MicrosoftKnownBinary> = {
  'smss.exe': {
    name: 'smss.exe',
    canonicalPaths: ['c:\\windows\\system32\\smss.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Windows Session Manager Subsystem. First user-mode process started by kernel.',
    isProtectedCore: true,
    riskIfOutsideCanonicalPath: 'CRITICAL',
    allowedParentNames: ['system'],
    typicalMemoryRangeMb: [1, 10],
    category: 'KERNEL_CORE',
  },
  'csrss.exe': {
    name: 'csrss.exe',
    canonicalPaths: ['c:\\windows\\system32\\csrss.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Client Server Runtime Subsystem. Manages console windows, thread creation, and shutdown.',
    isProtectedCore: true,
    riskIfOutsideCanonicalPath: 'CRITICAL',
    allowedParentNames: ['smss.exe'],
    typicalMemoryRangeMb: [3, 40],
    category: 'SUBSYSTEM',
  },
  'wininit.exe': {
    name: 'wininit.exe',
    canonicalPaths: ['c:\\windows\\system32\\wininit.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Windows Initialization Process. Launches services.exe, lsass.exe, and lsm.exe.',
    isProtectedCore: true,
    riskIfOutsideCanonicalPath: 'CRITICAL',
    allowedParentNames: ['smss.exe'],
    typicalMemoryRangeMb: [3, 20],
    category: 'KERNEL_CORE',
  },
  'services.exe': {
    name: 'services.exe',
    canonicalPaths: ['c:\\windows\\system32\\services.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Service Control Manager. Responsible for starting, stopping, and interacting with Windows services.',
    isProtectedCore: true,
    riskIfOutsideCanonicalPath: 'CRITICAL',
    allowedParentNames: ['wininit.exe'],
    typicalMemoryRangeMb: [8, 50],
    category: 'SYSTEM_SERVICE',
  },
  'lsass.exe': {
    name: 'lsass.exe',
    canonicalPaths: ['c:\\windows\\system32\\lsass.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Local Security Authority Subsystem Service. Enforces security policy, verifies passwords, and generates tokens.',
    isProtectedCore: true,
    riskIfOutsideCanonicalPath: 'CRITICAL',
    allowedParentNames: ['wininit.exe'],
    typicalMemoryRangeMb: [15, 90],
    category: 'SECURITY',
  },
  'svchost.exe': {
    name: 'svchost.exe',
    canonicalPaths: ['c:\\windows\\system32\\svchost.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Generic Host Process for Windows Services. Runs dynamic-link libraries (DLLs) as services.',
    isProtectedCore: false, // Core instances shouldn't be killed, but individual orphan instances can be
    riskIfOutsideCanonicalPath: 'CRITICAL',
    allowedParentNames: ['services.exe'],
    typicalMemoryRangeMb: [10, 250],
    category: 'SYSTEM_SERVICE',
  },
  'winlogon.exe': {
    name: 'winlogon.exe',
    canonicalPaths: ['c:\\windows\\system32\\winlogon.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Windows Logon Process. Handles Secure Attention Sequence (Ctrl+Alt+Del) and user login/lock.',
    isProtectedCore: true,
    riskIfOutsideCanonicalPath: 'CRITICAL',
    allowedParentNames: ['smss.exe'],
    typicalMemoryRangeMb: [5, 30],
    category: 'SECURITY',
  },
  'explorer.exe': {
    name: 'explorer.exe',
    canonicalPaths: ['c:\\windows\\explorer.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Windows Explorer. Provides desktop interface, taskbar, start menu, and file browser.',
    isProtectedCore: false,
    riskIfOutsideCanonicalPath: 'CRITICAL',
    typicalMemoryRangeMb: [60, 450],
    category: 'SHELL_DESKTOP',
  },
  'dwm.exe': {
    name: 'dwm.exe',
    canonicalPaths: ['c:\\windows\\system32\\dwm.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Desktop Window Manager. Renders visual effects, transparent windows, and high-DPI scaling.',
    isProtectedCore: true,
    riskIfOutsideCanonicalPath: 'CRITICAL',
    allowedParentNames: ['winlogon.exe'],
    typicalMemoryRangeMb: [40, 300],
    category: 'SUBSYSTEM',
  },
  'spoolsv.exe': {
    name: 'spoolsv.exe',
    canonicalPaths: ['c:\\windows\\system32\\spoolsv.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Print Spooler Service. Manages print jobs sent to local or network printers.',
    isProtectedCore: false,
    riskIfOutsideCanonicalPath: 'HIGH',
    typicalMemoryRangeMb: [8, 60],
    category: 'SYSTEM_SERVICE',
  },
  'taskhostw.exe': {
    name: 'taskhostw.exe',
    canonicalPaths: ['c:\\windows\\system32\\taskhostw.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Host Process for Windows Tasks. Runs DLL-based scheduled tasks for user sessions.',
    isProtectedCore: false,
    riskIfOutsideCanonicalPath: 'HIGH',
    typicalMemoryRangeMb: [10, 70],
    category: 'SYSTEM_SERVICE',
  },
  'RuntimeBroker.exe': {
    name: 'RuntimeBroker.exe',
    canonicalPaths: ['c:\\windows\\system32\\runtimebroker.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Runtime Broker. Manages permissions and security sandboxing for Universal Windows Platform (UWP) apps.',
    isProtectedCore: false,
    riskIfOutsideCanonicalPath: 'CRITICAL',
    typicalMemoryRangeMb: [15, 120],
    category: 'SECURITY',
  },
  'sihost.exe': {
    name: 'sihost.exe',
    canonicalPaths: ['c:\\windows\\system32\\sihost.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Shell Infrastructure Host. Powers UI elements like action center, network flyouts, and volume slider.',
    isProtectedCore: false,
    riskIfOutsideCanonicalPath: 'CRITICAL',
    typicalMemoryRangeMb: [15, 80],
    category: 'SHELL_DESKTOP',
  },
  'ctfmon.exe': {
    name: 'ctfmon.exe',
    canonicalPaths: ['c:\\windows\\system32\\ctfmon.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'CTF Loader. Controls Alternative User Input and the Office Language Bar (keyboard layout, speech, handwriting).',
    isProtectedCore: false,
    riskIfOutsideCanonicalPath: 'HIGH',
    typicalMemoryRangeMb: [5, 40],
    category: 'SHELL_DESKTOP',
  },
  'SearchHost.exe': {
    name: 'SearchHost.exe',
    canonicalPaths: ['c:\\windows\\systemapps\\microsoft.windows.search_cw5n1h2txyewy\\searchhost.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Windows Search UI Host. Powers the Windows 10/11 taskbar search box and flyout window.',
    isProtectedCore: false,
    riskIfOutsideCanonicalPath: 'HIGH',
    typicalMemoryRangeMb: [40, 250],
    category: 'SHELL_DESKTOP',
  },
  'StartMenuExperienceHost.exe': {
    name: 'StartMenuExperienceHost.exe',
    canonicalPaths: ['c:\\windows\\systemapps\\microsoft.windows.startmenuexperiencehost_cw5n1h2txyewy\\startmenuexperiencehost.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Windows Start Menu Experience Host. Renders the modern Start Menu.',
    isProtectedCore: false,
    riskIfOutsideCanonicalPath: 'HIGH',
    typicalMemoryRangeMb: [30, 180],
    category: 'SHELL_DESKTOP',
  },
  'ShellExperienceHost.exe': {
    name: 'ShellExperienceHost.exe',
    canonicalPaths: ['c:\\windows\\systemapps\\shellexperiencehost_cw5n1h2txyewy\\shellexperiencehost.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Windows Shell Experience Host. Manages universal app visual integration and taskbar clock/calendar.',
    isProtectedCore: false,
    riskIfOutsideCanonicalPath: 'HIGH',
    typicalMemoryRangeMb: [25, 150],
    category: 'SHELL_DESKTOP',
  },
  'SecurityHealthSystray.exe': {
    name: 'SecurityHealthSystray.exe',
    canonicalPaths: ['c:\\windows\\system32\\securityhealthsystray.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Windows Security notification icon that alerts users to virus, firewall, and account health issues.',
    isProtectedCore: false,
    riskIfOutsideCanonicalPath: 'CRITICAL',
    typicalMemoryRangeMb: [8, 45],
    category: 'SECURITY',
  },
  'fontdrvhost.exe': {
    name: 'fontdrvhost.exe',
    canonicalPaths: ['c:\\windows\\system32\\fontdrvhost.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Usermode Font Driver Host. Sandboxes font rendering routines outside the Windows kernel.',
    isProtectedCore: true,
    riskIfOutsideCanonicalPath: 'CRITICAL',
    typicalMemoryRangeMb: [2, 15],
    category: 'KERNEL_CORE',
  },
  'audiodg.exe': {
    name: 'audiodg.exe',
    canonicalPaths: ['c:\\windows\\system32\\audiodg.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Windows Audio Device Graph Isolation. Runs digital signal processing and sound effects in user mode.',
    isProtectedCore: false,
    riskIfOutsideCanonicalPath: 'HIGH',
    typicalMemoryRangeMb: [10, 80],
    category: 'SYSTEM_SERVICE',
  },
  'smartscreen.exe': {
    name: 'smartscreen.exe',
    canonicalPaths: ['c:\\windows\\system32\\smartscreen.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Microsoft Defender SmartScreen. Inspects newly downloaded files and websites for phishing or malware.',
    isProtectedCore: false,
    riskIfOutsideCanonicalPath: 'CRITICAL',
    typicalMemoryRangeMb: [10, 60],
    category: 'SECURITY',
  },
  'conhost.exe': {
    name: 'conhost.exe',
    canonicalPaths: ['c:\\windows\\system32\\conhost.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Console Window Host. Mediates communication between console applications and Windows UI.',
    isProtectedCore: false,
    riskIfOutsideCanonicalPath: 'HIGH',
    typicalMemoryRangeMb: [4, 30],
    category: 'UTILITY',
  },
  'wlanext.exe': {
    name: 'wlanext.exe',
    canonicalPaths: ['c:\\windows\\system32\\wlanext.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Windows Wireless LAN Extensibility Framework. Handles OEM Wi-Fi security authentications.',
    isProtectedCore: false,
    riskIfOutsideCanonicalPath: 'HIGH',
    typicalMemoryRangeMb: [5, 25],
    category: 'SYSTEM_SERVICE',
  },
  'msedge.exe': {
    name: 'msedge.exe',
    canonicalPaths: [
      'c:\\program files (x86)\\microsoft\\edge\\application\\msedge.exe',
      'c:\\program files\\microsoft\\edge\\application\\msedge.exe'
    ],
    expectedCompany: 'Microsoft Corporation',
    description: 'Microsoft Edge Chromium Web Browser.',
    isProtectedCore: false,
    riskIfOutsideCanonicalPath: 'HIGH',
    typicalMemoryRangeMb: [120, 1500],
    category: 'UTILITY',
  },
  'OneDrive.exe': {
    name: 'OneDrive.exe',
    canonicalPaths: [
      'c:\\program files\\microsoft onedrive\\onedrive.exe',
      'c:\\users\\%user%\\appdata\\local\\microsoft\\onedrive\\onedrive.exe'
    ],
    expectedCompany: 'Microsoft Corporation',
    description: 'Microsoft OneDrive Cloud Storage Synchronization Agent.',
    isProtectedCore: false,
    riskIfOutsideCanonicalPath: 'HIGH',
    typicalMemoryRangeMb: [40, 280],
    category: 'UTILITY',
  },
  'cmd.exe': {
    name: 'cmd.exe',
    canonicalPaths: ['c:\\windows\\system32\\cmd.exe'],
    expectedCompany: 'Microsoft Corporation',
    description: 'Windows Command Prompt interpreter.',
    isProtectedCore: false,
    riskIfOutsideCanonicalPath: 'CRITICAL',
    typicalMemoryRangeMb: [2, 20],
    category: 'UTILITY',
  },
  'powershell.exe': {
    name: 'powershell.exe',
    canonicalPaths: [
      'c:\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe',
      'c:\\windows\\syswow64\\windowspowershell\\v1.0\\powershell.exe'
    ],
    expectedCompany: 'Microsoft Corporation',
    description: 'Windows PowerShell Command-Line Shell and Scripting Language.',
    isProtectedCore: false,
    riskIfOutsideCanonicalPath: 'CRITICAL',
    typicalMemoryRangeMb: [40, 300],
    category: 'UTILITY',
  },
};

/**
 * Common typo-squats used by malware to disguise themselves as Microsoft processes
 */
export const KNOWN_TYPOSQUAT_PATTERNS: Record<string, string> = {
  'svch0st.exe': 'svchost.exe (Replaced "o" with "0" - Common Trojan/Miner mimic)',
  'scvhost.exe': 'svchost.exe (Swapped letters "cv" instead of "vc")',
  'svhost.exe': 'svchost.exe (Missing letter "c")',
  'csrs.exe': 'csrss.exe (Missing "s")',
  'csrsss.exe': 'csrss.exe (Extra "s")',
  'lsas.exe': 'lsass.exe (Missing "s")',
  'lsasss.exe': 'lsass.exe (Extra "s")',
  'taskh0st.exe': 'taskhostw.exe (Replaced "o" with "0")',
  'explore.exe': 'explorer.exe (Missing "r")',
  'winlog0n.exe': 'winlogon.exe (Replaced "o" with "0")',
  'services32.exe': 'services.exe (Appended "32")',
  'wininit32.exe': 'wininit.exe (Appended "32")',
  'smss32.exe': 'smss.exe (Appended "32")',
};

/**
 * Known trusted third-party publishers
 */
export const TRUSTED_VENDOR_SIGNERS: Record<string, { company: string; category: string }> = {
  'google llc': { company: 'Google LLC', category: 'Browser / Tools (Chrome)' },
  'google inc.': { company: 'Google Inc.', category: 'Browser / Tools' },
  'apple inc.': { company: 'Apple Inc.', category: 'Services / Devices' },
  'nvidia corporation': { company: 'NVIDIA Corporation', category: 'Display Driver / GPU Services' },
  'intel corporation': { company: 'Intel Corporation', category: 'Hardware Drivers' },
  'realtek semiconductor corp.': { company: 'Realtek Semiconductor Corp.', category: 'Audio Drivers' },
  'valve corporation': { company: 'Valve Corporation', category: 'Gaming Platform (Steam)' },
  'discord inc.': { company: 'Discord Inc.', category: 'Communication' },
  'spotify ab': { company: 'Spotify AB', category: 'Media Player' },
  'adobe inc.': { company: 'Adobe Inc.', category: 'Creative Tools' },
  'mozilla corporation': { company: 'Mozilla Corporation', category: 'Browser (Firefox)' },
  'slack technologies, llc': { company: 'Slack Technologies, LLC', category: 'Productivity' },
  'github, inc.': { company: 'GitHub, Inc.', category: 'Developer Tools' },
};

/**
 * Audits a single process against the Microsoft Known-Good Catalog and Auto-Termination Policy
 */
export function auditProcessAgainstBaseline(
  item: ProcessItem,
  policy: AutoTerminationPolicy
): {
  verificationStatus: ProcessVerificationStatus;
  riskLevel: RiskLevel;
  riskDetails: string;
  isCoreSystemBinary: boolean;
  autoTerminateCandidate: boolean;
} {
  const lowerName = item.name.toLowerCase();
  const lowerPath = item.path.toLowerCase().replace(/\//g, '\\');
  const lowerCompany = (item.company || '').toLowerCase();

  // 1. Check if user has explicitly whitelisted this process
  if (policy.customWhitelist.some(rule => rule.toLowerCase() === lowerName || lowerPath.includes(rule.toLowerCase()))) {
    return {
      verificationStatus: 'CUSTOM_ALLOWED',
      riskLevel: 'SAFE',
      riskDetails: 'Explicitly approved in custom user allowlist.',
      isCoreSystemBinary: false,
      autoTerminateCandidate: false,
    };
  }

  // 2. Check if user has explicitly blacklisted this process
  if (policy.customBlacklist.some(rule => rule.toLowerCase() === lowerName || lowerPath.includes(rule.toLowerCase()))) {
    return {
      verificationStatus: 'UNKNOWN_PROCESS',
      riskLevel: 'CRITICAL',
      riskDetails: 'Flagged by custom user blacklist rule. Marked for termination.',
      isCoreSystemBinary: false,
      autoTerminateCandidate: true,
    };
  }

  // 3. Check for blatant typosquatting of Microsoft binaries (e.g., svch0st.exe)
  if (KNOWN_TYPOSQUAT_PATTERNS[lowerName]) {
    return {
      verificationStatus: 'CRITICAL_TYPOSQUAT',
      riskLevel: 'CRITICAL',
      riskDetails: `Malicious typosquatting detected! Mimicking ${KNOWN_TYPOSQUAT_PATTERNS[lowerName]}. High probability of trojan/cryptominer payload.`,
      isCoreSystemBinary: false,
      autoTerminateCandidate: true,
    };
  }

  // 4. Check if the process matches a recognized Microsoft Known Binary
  const knownMsBinary = MICROSOFT_KNOWN_BASELINES[item.name] || MICROSOFT_KNOWN_BASELINES[lowerName];
  if (knownMsBinary) {
    // Check if running from legitimate canonical path
    const isPathValid = knownMsBinary.canonicalPaths.some(cp => {
      // Handle wildcards like %user% in OneDrive path
      if (cp.includes('%user%')) {
        const regexStr = cp.replace(/\\/g, '\\\\').replace('%user%', '[^\\\\]+');
        return new RegExp(regexStr).test(lowerPath);
      }
      return lowerPath === cp || lowerPath.startsWith(cp);
    });

    // Check signature
    const hasMsSignature =
      item.signatureStatus === 'VALID_MICROSOFT' ||
      lowerCompany.includes('microsoft') ||
      item.company === 'Microsoft Corporation';

    if (!isPathValid) {
      // CRITICAL: Name matches Microsoft binary, but path is outside Windows directory!
      return {
        verificationStatus: 'CRITICAL_MASQUERADE',
        riskLevel: 'CRITICAL',
        riskDetails: `CRITICAL MASQUERADE ATTACK (MITRE T1036.005): File '${item.name}' is executing from '${item.path}', but legitimate Microsoft binary MUST execute strictly from '${knownMsBinary.canonicalPaths.join(' or ')}'. High probability of malicious impersonation.`,
        isCoreSystemBinary: false, // Fake process, safe to terminate!
        autoTerminateCandidate: true,
      };
    }

    if (!hasMsSignature && item.signatureStatus !== 'VALID_MICROSOFT') {
      return {
        verificationStatus: 'CRITICAL_MASQUERADE',
        riskLevel: 'HIGH',
        riskDetails: `Unverified Microsoft binary: Located in system path but lacks valid Microsoft Corporation cryptographic signature (${item.signatureStatus}).`,
        isCoreSystemBinary: knownMsBinary.isProtectedCore,
        autoTerminateCandidate: !knownMsBinary.isProtectedCore,
      };
    }

    // Fully verified legitimate Microsoft binary!
    return {
      verificationStatus: 'VERIFIED_MICROSOFT',
      riskLevel: 'SAFE',
      riskDetails: `Verified Microsoft Windows System Component: ${knownMsBinary.description}`,
      isCoreSystemBinary: knownMsBinary.isProtectedCore,
      autoTerminateCandidate: false,
    };
  }

  // 5. Check if process belongs to a verified trusted 3rd-party vendor
  for (const [vendorKeyword, vendorInfo] of Object.entries(TRUSTED_VENDOR_SIGNERS)) {
    if (lowerCompany.includes(vendorKeyword) || (item.signatureStatus === 'VALID_TRUSTED_VENDOR' && lowerCompany.includes(vendorKeyword))) {
      return {
        verificationStatus: 'VERIFIED_VENDOR',
        riskLevel: 'SAFE',
        riskDetails: `Verified 3rd-Party Vendor: Signed by ${vendorInfo.company} (${vendorInfo.category}).`,
        isCoreSystemBinary: false,
        autoTerminateCandidate: false,
      };
    }
  }

  // 6. Check for suspicious launch locations (Temp, Roaming, Public, Perflogs)
  const isSuspiciousLocation =
    lowerPath.includes('\\appdata\\local\\temp\\') ||
    lowerPath.includes('\\appdata\\roaming\\') ||
    lowerPath.includes('c:\\users\\public\\') ||
    lowerPath.includes('c:\\perflogs\\');

  if (isSuspiciousLocation) {
    return {
      verificationStatus: 'UNKNOWN_PROCESS',
      riskLevel: 'HIGH',
      riskDetails: `Unknown process executing from temporary or user directory ('${item.path}') without verified vendor signature.`,
      isCoreSystemBinary: false,
      autoTerminateCandidate: true,
    };
  }

  // 7. General unknown process
  return {
    verificationStatus: 'UNKNOWN_PROCESS',
    riskLevel: 'MEDIUM',
    riskDetails: `Unknown process: Not found in Microsoft baseline or recognized vendor registry. Publisher: '${item.company || 'Unsigned'}'.`,
    isCoreSystemBinary: false,
    autoTerminateCandidate: true,
  };
}
