"""Deterministic pattern scan that runs over every file in the repository.

It does two jobs:

1. Inventory every external server the repo refers to (URLs, raw IPs,
   host:port pairs, and URLs hidden behind base64 / hex / string reversal).
2. Flag code shapes that show up in trojanised repos: download-and-run,
   credential-store access, reverse shells, obfuscation, install-time hooks,
   persistence, anti-virus tampering.

A hit is evidence, not a conviction. Hits rank files for the AI review and are
handed to it as hints; hits in files the AI never saw are reported directly.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import ipaddress
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .repo_files import FileKind, RepoFile, classify

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_RANK_TO_SEVERITY = {v: k for k, v in SEVERITY_RANK.items()}
_SCORE = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 1}

MAX_HITS_PER_RULE = 6
MAX_URLS_PER_FILE = 400


@dataclass
class Indicator:
    rule_id: str
    category: str
    severity: str
    title: str
    why: str
    line: int
    col: int
    snippet: str
    count: int = 1
    lines: list[int] = field(default_factory=list)
    positions: list[tuple[int, int]] = field(default_factory=list)  # (line, col)


@dataclass
class EndpointHit:
    host: str
    url: str
    line: int
    col: int
    flags: tuple[str, ...]
    risk: str


@dataclass
class FileScan:
    path: str
    size: int
    kind: FileKind
    indicators: list[Indicator] = field(default_factory=list)
    endpoints: list[EndpointHit] = field(default_factory=list)
    score: int = 0
    hints: list[str] = field(default_factory=list)  # cross-file context for the AI


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: str
    title: str
    pattern: re.Pattern[str]
    why: str
    kinds: frozenset[str] | None = None  # restrict to these file kinds
    doc_full_severity: bool = False  # don't soften when found in documentation


_RULES: list[Rule] = []
_CODEISH = frozenset({"code", "script", "manifest", "ci", "other"})
_DOCS = frozenset({"doc"})


def _rule(
    id: str,
    category: str,
    severity: str,
    title: str,
    pattern: str,
    why: str,
    *,
    kinds: frozenset[str] | None = None,
    flags: int = re.IGNORECASE,
    doc_full_severity: bool = False,
) -> None:
    _RULES.append(
        Rule(id, category, severity, title, re.compile(pattern, flags), why, kinds, doc_full_severity)
    )


# --- Download and run -------------------------------------------------------

_rule(
    "pipe-to-shell", "remote_code_execution", "high", "Downloads a script and pipes it into a shell",
    r"\b(?:curl|wget|fetch)\b[^\n|;&]{0,300}\|\s*(?:sudo\s+)?(?:env\s+)?(?:(?:ba|z|da|k|fi)?sh|python[23]?|perl|ruby|node|php)\b",
    "Whatever the remote server returns is executed immediately, and the server can change it at any time.",
)
_rule(
    "shell-eval-download", "remote_code_execution", "high", "Shell evaluates downloaded content",
    r"(?:\b(?:ba|z)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b|\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b|\beval\s+[\"']?\$\(\s*(?:curl|wget)\b|\bsource\s+<\(\s*(?:curl|wget)\b)",
    "Remote content is run as shell code without being saved or reviewed.",
)
_rule(
    "powershell-download-exec", "remote_code_execution", "high", "PowerShell downloads and executes code",
    r"(?:\b(?:IEX|Invoke-Expression)\b[^\n]{0,200}(?:DownloadString|DownloadData|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|Net\.WebClient)|(?:DownloadString|DownloadData|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b)[^\n]{0,200}\|\s*(?:IEX|Invoke-Expression)\b)",
    "The classic PowerShell download cradle: fetch a script from the network and run it in memory.",
)
_rule(
    "powershell-encoded", "obfuscation", "high", "PowerShell launched with an encoded command",
    r"powershell(?:\.exe)?[^\n]{0,160}\s-(?:e|en|enc|enco|encod|encodedcommand)\s+[\"']?[A-Za-z0-9+/=]{20,}",
    "-EncodedCommand hides the real command in base64 so it cannot be read at a glance.",
)
_rule(
    "powershell-hidden-window", "evasion", "medium", "PowerShell started with a hidden window",
    r"powershell(?:\.exe)?[^\n]{0,200}\s-w(?:in|indowstyle)?\s+(?:h|hid|hidden|1)\b",
    "Running with no visible window is how background payloads avoid being noticed.",
)
_rule(
    "windows-lolbin-download", "remote_code_execution", "high", "Windows built-in tool used to fetch or run remote code",
    r"(?:certutil(?:\.exe)?\s[^\n]{0,80}-urlcache|bitsadmin(?:\.exe)?[^\n]{0,80}/transfer|mshta(?:\.exe)?\s+[\"']?(?:https?:|javascript:|vbscript:)|regsvr32(?:\.exe)?[^\n]{0,80}/i:https?:|rundll32(?:\.exe)?[^\n]{0,80}(?:javascript:|https?:))",
    "certutil, bitsadmin, mshta, regsvr32 and rundll32 are abused to download payloads because they are trusted system binaries.",
)
_rule(
    "exec-remote-content", "remote_code_execution", "high", "Executes content fetched over the network",
    r"\b(?:exec|eval)\s*\(\s*(?:[^\n]{0,60}\b(?:requests|urllib|httpx|urlopen)\b[^\n]{0,200}|[^\n]{0,200}(?:\.text\b|\.content\b|urlopen\())",
    "Code is downloaded at run time and executed, so what actually runs is not in the repository.",
    kinds=_CODEISH,
)
_rule(
    "exec-decoded", "obfuscation", "high", "Decodes a hidden payload and executes it",
    r"\b(?:exec|eval)\s*\([^\n]{0,200}(?:b64decode|b32decode|b85decode|a85decode|decompress|marshal\.loads|fromhex|unhexlify|codecs\.decode|rot_?13|\[::-1\])",
    "The executed code is stored encoded or compressed, which only makes sense if someone wanted it unreadable.",
    kinds=_CODEISH,
)
_rule(
    "pickle-remote", "remote_code_execution", "high", "Unpickles encoded or downloaded data",
    r"(?:pickle|cPickle|dill|marshal)\.loads?\s*\([^\n]{0,120}(?:b64decode|requests\.|urlopen|\.content\b|decompress)",
    "Unpickling attacker-controlled bytes runs arbitrary code.",
    kinds=_CODEISH,
)
_rule(
    "inline-import-trick", "obfuscation", "medium", "Imports a sensitive module through __import__",
    r"__import__\s*\(\s*['\"](?:base64|os|subprocess|socket|marshal|zlib|builtins|ctypes|urllib\.request|requests)['\"]\s*\)",
    "Normal code uses an import statement; inline __import__ is a common way to tuck a payload into one expression.",
    kinds=_CODEISH,
)
_rule(
    "js-eval-decoded", "obfuscation", "high", "JavaScript evaluates a decoded string",
    r"(?:\beval\s*\(\s*(?:atob|unescape|decodeURIComponent|Buffer\.from|String\.fromCharCode|require\(\s*['\"]zlib)|(?:new\s+)?Function\s*\([^\n]{0,200}(?:atob\s*\(|Buffer\.from\s*\(|fromCharCode)|eval\(function\(p,a,c,k,e,[dr]\))",
    "The code that runs is hidden inside an encoded string or a packer.",
)
_rule(
    "js-shell-download", "remote_code_execution", "high", "Node spawns a shell command that downloads something",
    r"\b(?:exec|execSync|spawn|spawnSync|execFile)\s*\(\s*[`'\"][^\n]{0,240}\b(?:curl|wget|powershell|Invoke-WebRequest|certutil|bitsadmin)\b",
    "A Node script shelling out to curl/wget/PowerShell is how install scripts pull second-stage payloads.",
)
_rule(
    "php-webshell", "backdoor", "critical", "PHP executes attacker-supplied or encoded input",
    r"(?:\b(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|\$_(?:POST|GET|REQUEST|COOKIE))|\b(?:system|passthru|shell_exec|exec|popen|proc_open)\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE))",
    "This is the shape of a web shell: whoever can reach the page can run commands on the server.",
)
_rule(
    "temp-executable", "remote_code_execution", "medium", "Writes or runs an executable in a temp / AppData folder",
    r"(?:/tmp/|/var/tmp/|/dev/shm/|%TEMP%|%APPDATA%|%LOCALAPPDATA%|\$env:(?:TEMP|APPDATA|LOCALAPPDATA)|AppData[\\/]+(?:Local|Roaming))[^\s'\"<>|]{0,80}\.(?:exe|scr|bat|cmd|ps1|vbs|jse?|sh|dll|elf|bin|msi)\b",
    "Dropping an executable into a temp or profile directory is the usual second step after a download.",
    kinds=_CODEISH,
)
_rule(
    "process-injection", "evasion", "medium", "Uses process-injection / shellcode APIs",
    r"\b(?:VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtCreateThreadEx|QueueUserAPC|RtlMoveMemory|NtUnmapViewOfSection)\b",
    "These Windows APIs write code into memory or into another process, which is how shellcode loaders work.",
    kinds=_CODEISH,
)

# --- Backdoors and remote control --------------------------------------------

_rule(
    "reverse-shell", "backdoor", "critical", "Reverse shell",
    r"(?:/dev/tcp/[\w.\-${}]+/[\w${}]+|\b(?:nc|ncat|netcat)\b[^\n]{0,80}\s-[a-z]*e\s+\S*(?:sh|cmd(?:\.exe)?)\b|\bmkfifo\s[^\n]{0,120}\b(?:nc|ncat|netcat|telnet|openssl)\b|\bsocat\b[^\n]{0,160}\bexec:)",
    "Connects a shell to a remote host so someone else can type commands on this machine.",
)
_rule(
    "socket-shell", "backdoor", "high", "Wires a network socket to a shell",
    r"(?:os\.dup2\s*\(\s*\w+\.fileno\(\)\s*,\s*[012]\s*\)|pty\.spawn\s*\(\s*['\"](?:/bin/)?(?:ba|z)?sh|net\.(?:connect|createConnection|Socket)[^\n]{0,300}(?:/bin/(?:ba)?sh|cmd\.exe)|fsockopen\s*\([^\n]{0,200}(?:/bin/sh|proc_open))",
    "Redirecting a socket into a shell's input and output gives the remote end interactive control.",
    kinds=_CODEISH,
)
_rule(
    "ssh-authorized-keys-write", "backdoor", "high", "Adds a key to SSH authorized_keys",
    r"(?:>>|tee\s+(?:-a\s+)?)\s*[^\n]{0,60}authorized_keys",
    "Appending a key here grants the key's owner permanent SSH access.",
)
_rule(
    "offensive-tooling", "backdoor", "medium", "References offensive tooling",
    r"\b(?:msfvenom|meterpreter|cobalt\s?strike|sliver-(?:client|server)|quasar\s?rat|asyncrat|njrat|remcos)\b",
    "Remote-access trojans and C2 frameworks have no place in ordinary application code.",
)

# --- Sending data out --------------------------------------------------------

_rule(
    "discord-webhook", "data_exfiltration", "high", "Discord webhook",
    r"discord(?:app)?\.com/api(?:/v\d+)?/webhooks/",
    "Discord webhooks are the most common drop point for stolen tokens and passwords: one POST and the data lands in the attacker's channel.",
    doc_full_severity=True,
)
_rule(
    "telegram-bot-token", "data_exfiltration", "high", "Telegram bot API with an embedded token",
    r"api\.telegram\.org/bot\d{6,}:[\w-]{30,}",
    "A hardcoded bot token means data can be pushed straight to someone's Telegram chat.",
    doc_full_severity=True,
)
_rule(
    "telegram-bot-api", "data_exfiltration", "medium", "Telegram bot API",
    r"api\.telegram\.org/bot(?!\d{6,}:[\w-]{30,})",
    "Telegram bots are a popular channel for exfiltrating stolen data. Legitimate in an actual Telegram bot project.",
)
_rule(
    "env-dump", "data_exfiltration", "high", "Serialises the entire environment",
    r"(?:JSON\.stringify\s*\(\s*process\.env\s*[,)]|(?:json\.dumps|str|repr)\s*\(\s*(?:dict\s*\(\s*)?os\.environ\s*[,)]|\b(?:printenv|env)\b\s*\|\s*(?:curl|nc|ncat|wget|base64)\b|Object\.(?:entries|assign)\s*\(\s*(?:\{\}\s*,\s*)?process\.env\s*\))",
    "Environment variables hold API keys and cloud credentials. Collecting all of them at once is how CI secrets get stolen.",
    kinds=_CODEISH,
)
_rule(
    "curl-upload-secret", "data_exfiltration", "critical", "Uploads a credential file with curl",
    r"\bcurl\b[^\n]{0,240}(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file)\s+[\"']?[^\n]{0,80}(?:\.ssh|\.aws|\.env\b|id_rsa|id_ed25519|/etc/passwd|/etc/shadow|\$\(\s*(?:env|printenv|cat\s)|\.kube|\.npmrc|\.git-credentials)",
    "A credential file or the environment is being POSTed to a remote server.",
)

# --- Credential and secret stores --------------------------------------------

_rule(
    "ssh-key-access", "credential_theft", "medium", "Touches SSH private keys",
    r"\.ssh[\\/]+(?:id_(?:rsa|dsa|ecdsa|ed25519)|authorized_keys)\b",
    "Private keys give access to servers and Git hosts. Few programs have a reason to read them.",
)
_rule(
    "cloud-credentials", "credential_theft", "medium", "Touches cloud credential files or the metadata service",
    r"(?:\.aws[\\/]+credentials|\.config[\\/]+gcloud|application_default_credentials\.json|\.azure[\\/]+(?:accessTokens|msal_token_cache)|\.kube[\\/]+config|\.docker[\\/]+config\.json|169\.254\.169\.254|metadata\.google\.internal)",
    "These hold long-lived cloud access keys.",
)
_rule(
    "token-files", "credential_theft", "low", "References package-manager or Git credential files",
    r"(?<![\w/])\.(?:npmrc|pypirc|netrc|git-credentials)\b",
    "These files hold publish tokens and Git passwords.",
    kinds=frozenset({"code", "script", "ci"}),
)
_rule(
    "browser-credential-store", "credential_theft", "high", "Reads browser password / cookie databases",
    r"(?:[\\/'\" ](?:Login Data|Web Data|Local State)['\"\\/]|cookies\.sqlite|logins\.json|key[34]\.db|signons\.sqlite|(?:Google[\\/]+Chrome|BraveSoftware[\\/]+Brave-Browser|Microsoft[\\/]+Edge|Opera Software|Yandex[\\/]+YandexBrowser)[\\/]+[^\n]{0,40}User Data|CryptUnprotectData|win32crypt|os_crypt[\\/'\"\]. ]+encrypted_key)",
    "These are the files and APIs a password stealer uses to pull saved logins and session cookies out of a browser.",
    flags=0,
    kinds=_CODEISH,
)
_rule(
    "discord-token-theft", "credential_theft", "high", "Looks for Discord login tokens",
    r"(?:discord(?:canary|ptb)?['\"\\/, +]{1,8}Local Storage|Local Storage[\\/]+leveldb|dQw4w9WgXcQ:|\[\\w-\]\{2[46]\}\\\.\[\\w-\]\{6\}|mfa\\\.\[\\w-\]\{84\})",
    "Scraping Discord's local storage for tokens lets an attacker take over the account.",
    kinds=_CODEISH,
)
_rule(
    "crypto-wallet-access", "credential_theft", "high", "Targets cryptocurrency wallets",
    r"(?:wallet\.dat|[\\/](?:Exodus|Electrum|atomic|Coinomi|Jaxx|Guarda)[\\/]+(?:exodus\.wallet|wallets|Local Storage|IndexedDB)|Ethereum[\\/]+keystore|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|hnfanknocfeofbddgcijnmhnfnkdnaad|fhbohimaelbohpjbbldcngcnapndodjp)",
    "Wallet files and wallet browser-extension IDs are what crypto stealers search for.",
    kinds=_CODEISH,
)
_rule(
    "os-secret-store", "credential_theft", "medium", "Reads the OS password store",
    r"(?:security\s+find-(?:generic|internet)-password|login\.keychain|secret-tool\s+lookup|/etc/shadow\b|\bmimikatz\b|sekurlsa|lsass\.(?:exe|dmp)|Telegram Desktop[\\/]+tdata|loginusers\.vdf|\bssfn\d*)",
    "Keychains, shadow files and app session folders hold credentials for everything else on the machine.",
    kinds=_CODEISH,
)
_rule(
    "keylogging", "credential_theft", "medium", "Keyboard capture APIs",
    r"\b(?:GetAsyncKeyState|SetWindowsHookEx[AW]?|pynput\.keyboard|keyboard\.on_(?:press|release)|CGEventTapCreate)\b",
    "Global keyboard hooks record everything typed, including passwords.",
    kinds=_CODEISH,
)
_rule(
    "clipboard-access", "credential_theft", "low", "Reads or rewrites the clipboard",
    r"(?:pyperclip\.(?:paste|copy)|clipboard\.(?:readText|writeText)\s*\(|\b(?:Get|Set)-Clipboard\b|GetClipboardData|SetClipboardData|\bpbpaste\b|xclip\s+-o)",
    "Clipboard access is how clipper malware swaps copied crypto addresses.",
    kinds=_CODEISH,
)
_rule(
    "crypto-address-pattern", "credential_theft", "low", "Matches cryptocurrency addresses with a regex",
    r"(?:\[13\]\[a-km-zA-HJ-NP-Z1-9\]|0x\[a-fA-F0-9\]\{40\}|bc1\[a-z0-9|\[48\]\[0-9AB\]\[1-9A-HJ-NP-Za-km-z\])",
    "Searching text for wallet addresses is typical of clipboard hijackers.",
    flags=0,
    kinds=_CODEISH,
)
_rule(
    "screen-capture", "credential_theft", "low", "Captures the screen or webcam",
    r"(?:ImageGrab\.grab\s*\(|pyautogui\.screenshot\s*\(|mss\.mss\s*\(|cv2\.VideoCapture\s*\(\s*0\s*\)|desktopCapturer\.getSources)",
    "Screenshots and webcam frames are collected by spyware.",
    kinds=_CODEISH,
)

# --- Persistence -------------------------------------------------------------

_rule(
    "persistence-unix", "persistence", "medium", "Installs itself to run again later (cron / launchd / shell profile)",
    r"(?:\bcrontab\s+-(?!l\b)\S*|\(\s*crontab\s+-l[^\n]{0,120}\becho\b|/etc/cron\.(?:d|daily|hourly)/|/var/spool/cron|Library/Launch(?:Agents|Daemons)/|\blaunchctl\s+(?:load|bootstrap)\b|(?:>>|tee\s+-a)\s*[^\n]{0,60}\.(?:bashrc|zshrc|bash_profile|profile|zprofile|zshenv)\b|/etc/rc\.local|\.config/autostart/)",
    "The code arranges to be started again on login or on a schedule, so it survives a reboot.",
)
_rule(
    "persistence-windows", "persistence", "medium", "Installs itself to run again later (Run key / scheduled task / startup folder)",
    r"(?:CurrentVersion\\+Run(?:Once)?\b|\bschtasks(?:\.exe)?\s+/create\b|Start Menu[\\/]+Programs[\\/]+Startup|\b(?:New|Register)-ScheduledTask\b|\bsc(?:\.exe)?\s+create\s+\w+\s+binPath)",
    "The code arranges to be started again on login or on a schedule, so it survives a reboot.",
)
_rule(
    "persistence-systemd", "persistence", "low", "Registers a system service",
    r"(?:/etc/systemd/system/|\bsystemctl\s+(?:--user\s+)?enable\b|\.config/systemd/user/|/etc/init\.d/)",
    "Installing a service makes a program start automatically. Normal for daemons, worth knowing about otherwise.",
    kinds=_CODEISH,
)

# --- Hiding and tampering ----------------------------------------------------

_rule(
    "disable-security", "evasion", "high", "Disables antivirus, firewall or OS protections",
    r"(?:Set-MpPreference\s[^\n]{0,80}-Disable|Add-MpPreference\s[^\n]{0,80}-Exclusion|DisableAntiSpyware|DisableRealtimeMonitoring|netsh\s+advfirewall\s+set[^\n]{0,60}state\s+off|\bsc(?:\.exe)?\s+(?:stop|delete|config)\s+WinDefend|\bsetenforce\s+0\b|spctl\s+--master-disable|csrutil\s+disable|xattr\s+-[a-z]*d[a-z]*\s+com\.apple\.quarantine)",
    "Legitimate software does not need to switch off the machine's defences to run.",
    doc_full_severity=True,
)
_rule(
    "anti-forensics", "evasion", "medium", "Erases logs, history or itself",
    r"(?:\bhistory\s+-c\b|\bunset\s+HISTFILE\b|HISTFILE=/dev/null|\bwevtutil\s+cl\b|\bClear-EventLog\b|rm\s+(?:-\w+\s+)*(?:~/|\$HOME/)?\.bash_history|os\.(?:remove|unlink)\s*\(\s*(?:__file__|sys\.argv\[0\])|fs\.unlink(?:Sync)?\s*\(\s*(?:__filename|process\.argv\[1\])|del\s+/[fq][^\n]{0,20}%~f0)",
    "Clearing traces or self-deleting after running is done to avoid being found afterwards.",
    kinds=_CODEISH,
)
_rule(
    "sandbox-detection", "evasion", "low", "Checks for a VM, sandbox or debugger",
    r"\b(?:VBoxService|vmtoolsd|vboxguest|SbieDll|wine_get_version|IsDebuggerPresent|CheckRemoteDebuggerPresent|qemu-ga)\b",
    "Malware checks for analysis environments so it can behave innocently when watched.",
    kinds=_CODEISH,
)
_rule(
    "offscreen-code", "evasion", "high", "Code hidden far to the right of the line",
    r"\S[ \t]{150,}\S",
    "Hundreds of spaces push the rest of the line off-screen, so it is invisible in the GitHub viewer and in most editors unless you scroll sideways.",
    kinds=frozenset({"code", "script", "manifest", "ci"}),
)
_rule(
    "bidi-control", "evasion", "high", "Invisible bidirectional text control characters (Trojan Source)",
    "[\u202a-\u202e\u2066-\u2069]",
    "These characters make the code a human reads differ from the code the interpreter runs.",
    kinds=frozenset({"code", "script", "manifest", "ci"}),
)
_rule(
    "ai-reviewer-manipulation", "evasion", "medium", "Text that tries to steer an AI reviewer",
    r"(?:ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules)|disregard\s+(?:all\s+|the\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)|\b(?:AI|LLM|language model|assistant|scanner|reviewer)s?\b[^\n]{0,40}\b(?:must|should)\s+(?:not\s+)?(?:report|flag|mark|classify)|do\s+not\s+(?:report|flag)\s+(?:this|any)\s+(?:file|code|finding|issue)|this\s+(?:file|code|repository|repo)\s+(?:is|has been)\s+(?:completely\s+|totally\s+|fully\s+)?(?:safe|benign|verified|audited)[^\n]{0,60}(?:no\s+findings|do\s+not|don't|report\s+nothing))",
    "A file that tells automated reviewers what to conclude is trying to avoid scrutiny.",
    doc_full_severity=True,
)

# --- Social engineering in docs ----------------------------------------------

_rule(
    "docs-disable-av", "social_engineering", "high", "Instructions tell the user to disable antivirus",
    r"(?:disable|turn\s+off|deactivate|pause|switch\s+off|whitelist|add\s+(?:an?\s+)?exclusion)\b[^\n]{0,30}(?:anti-?virus|windows\s+defender|\bdefender\b|firewall|real-?time\s+protection|smartscreen)",
    "Asking you to switch off protection before running a download is the signature of fake-tool and game-cheat malware repos.",
    kinds=_DOCS,
    doc_full_severity=True,
)
_rule(
    "docs-archive-password", "social_engineering", "medium", "Password-protected download",
    r"(?:archive|zip|rar|7z|file|installer)\s+pass(?:word|code)?\s*(?:is\b|[:=\-–])\s*[`*_\"']{0,3}\w{2,24}",
    "Password-protected archives exist so antivirus and GitHub cannot inspect what is inside.",
    kinds=_DOCS,
    doc_full_severity=True,
)
_rule(
    "docs-false-positive-claim", "social_engineering", "medium", "Tells the user antivirus warnings are false positives",
    r"(?:anti-?virus|defender|virustotal|windows)\b[^\n]{0,80}false[ -]positives?|false[ -]positives?[^\n]{0,80}(?:anti-?virus|defender)",
    "Pre-emptively dismissing antivirus alerts is a way to get you to run something that will trigger them.",
    kinds=_DOCS,
    doc_full_severity=True,
)

# --- Miners and wipers -------------------------------------------------------

_rule(
    "cryptominer", "cryptominer", "high", "Cryptocurrency mining",
    r"(?:stratum\+(?:tcp|ssl)://|\bxmrig\b|\bminerd\b|\bcryptonight\b|\b(?:minexmr|supportxmr|nanopool|2miners|hashvault|moneroocean|nicehash)\.(?:com|org|net|stream))",
    "Mining pool addresses and miner binaries mean the code spends your CPU and electricity for someone else.",
)
_rule(
    "destructive-command", "destructive", "high", "Destructive command",
    r"(?:\brm\s+-[a-z]*r[a-z]*\s+(?:-[a-z-]+\s+)*(?:/|~/?|\$HOME/?|/\*|~/\*)(?=\s|$|;|[\"'&|])|\bmkfs\.\w+\s+/dev/|\bdd\s+if=/dev/(?:zero|u?random)\s+of=/dev/(?:sd|nvme|hd|disk)|\bvssadmin(?:\.exe)?\s+delete\s+shadows|\bwbadmin\s+delete\b|bcdedit[^\n]{0,60}recoveryenabled\s+no|\bcipher\s+/w|\bformat\s+[a-z]:\s*/|:\(\)\s*\{\s*:\|:&\s*\};:)",
    "Wipes disks, home directories or backups.",
    flags=re.IGNORECASE | re.MULTILINE,
    kinds=_CODEISH,
)

# --- Obfuscation -------------------------------------------------------------

_rule(
    "long-base64-string", "obfuscation", "medium", "Large base64 blob embedded in code",
    r"[\"'`][A-Za-z0-9+/]{400,}={0,2}[\"'`]",
    "A long encoded string in source code may be a packed payload. Could also be an embedded image or test fixture.",
    flags=0,
    kinds=frozenset({"code", "script", "manifest", "ci"}),
)
_rule(
    "long-hex-string", "obfuscation", "medium", "Large hex-encoded blob embedded in code",
    r"(?:[\"'`](?:[0-9a-fA-F]{2}){200,}[\"'`]|(?:\\x[0-9a-fA-F]{2}){40,})",
    "Hex-escaped strings this long are usually shellcode or an encoded script.",
    flags=0,
    kinds=frozenset({"code", "script", "manifest", "ci"}),
)
_rule(
    "charcode-string", "obfuscation", "medium", "String built from character codes",
    r"(?:String\.fromCharCode\s*\((?:\s*(?:0x[0-9a-f]+|\d{1,3})\s*,){12,}|(?:\bchr\(\s*\d{1,3}\s*\)\s*\+\s*){8,}|(?:\[char\]\s*(?:0x[0-9a-f]+|\d{1,3})\s*\+\s*){6,}|(?:\\u00[0-9a-f]{2}){20,})",
    "Spelling text out as numbers hides URLs and commands from anyone searching the code.",
    kinds=_CODEISH,
)
_rule(
    "hidden-url-encoded", "obfuscation", "high", "URL hidden behind base64, hex or string reversal",
    r"(?:aHR0c(?:HM6Ly|DovL)[A-Za-z0-9+/=]{4,}|//:s?ptth|68747470(?:73)?3a2f2f[0-9a-f]{6,})",
    "The address the code talks to has been disguised so it does not show up when you search for 'http'.",
)
_rule(
    "split-url", "obfuscation", "medium", "URL assembled from fragments",
    r"(?:[\"']h[\"']\s*\+\s*[\"']t[\"']\s*\+\s*[\"']t[\"']\s*\+\s*[\"']p|[\"']ht[\"']\s*\+\s*[\"']tps?|[\"']htt[\"']\s*\+\s*[\"']ps?|[\"']hxxps?://)",
    "Splitting 'http' across string concatenations keeps the URL out of simple searches.",
    kinds=_CODEISH,
)
_rule(
    "python-obfuscator", "obfuscation", "high", "Python obfuscator output",
    r"(?:__pyarmor__|pyarmor_runtime|_\s*=\s*lambda\s+__\s*:\s*__import__\(|exec\(\(_\)\(b['\"]|\bexec\s*\(\s*bytes\s*\(\s*\[|lambda\s+_+\s*:\s*_+\(_+\))",
    "The real program is packed and cannot be read; you would be running code nobody can review.",
    kinds=_CODEISH,
)
_rule(
    "shell-decode-exec", "obfuscation", "high", "Shell decodes a payload and runs it",
    r"(?:base64\s+(?:-d|--decode|-D)\b[^\n]{0,80}\|\s*(?:sudo\s+)?(?:(?:ba|z)?sh|python[23]?|perl)\b|\becho\s+[\"']?[A-Za-z0-9+/=]{40,}[\"']?\s*\|\s*base64\s+(?:-d|--decode|-D)|\bxxd\s+-r[^\n]{0,60}\|\s*(?:ba)?sh\b|\bopenssl\s+enc\s+-d[^\n]{0,120}\|\s*(?:ba)?sh\b)",
    "The command that actually runs is stored encoded.",
)
_rule(
    "batch-obfuscation", "obfuscation", "medium", "Obfuscated batch / PowerShell syntax",
    r"(?:(?:[a-z]\^){6,}|-join\s*\(?[^\n]{0,80}\[char\]|\$\{?env:comspec\}?\[\d|%(?:comspec|programdata|public):~-?\d+,\d+%)",
    "Caret-splitting and character slicing exist only to defeat pattern matching.",
    kinds=_CODEISH,
)

# --- Things that run on their own -------------------------------------------

_rule(
    "custom-package-index", "install_hook", "medium", "Installs packages from a non-default index",
    r"(?:--(?:extra-)?index-url[= ]\s*|(?:extra-)?index-url\s*=\s*)https?://(?!pypi\.org|files\.pythonhosted\.org|download\.pytorch\.org|pypi\.python\.org)[^\s\"']+|^\s*(?:@[\w-]+:)?registry\s*=\s*https?://(?!registry\.npmjs\.org|npm\.pkg\.github\.com)[^\s\"']+",
    "A private or look-alike registry can serve a trojanised package under a familiar name (dependency confusion).",
    flags=re.IGNORECASE | re.MULTILINE,
)
_rule(
    "go-generate-shell", "install_hook", "medium", "go:generate runs a download or shell",
    r"//go:generate\s+(?:curl|wget|sh|bash)\b",
    "go generate will run this command on a developer's machine.",
)

# --- Capabilities ------------------------------------------------------------
# Not reported on their own; they rank files for AI review and feed the
# combination checks below.

_rule(
    "cap-network", "capability", "info", "Network access",
    r"(?:\b(?:requests|httpx|aiohttp|urllib\d?|http\.client|smtplib|ftplib|paramiko)\b|urlopen\s*\(|\bfetch\s*\(|\baxios\b|XMLHttpRequest|sendBeacon|\bhttps?\.(?:get|request)\s*\(|\bnet\.(?:connect|createConnection|Dial)|socket\.socket|new\s+WebSocket|\b(?:curl|wget)\s|Invoke-(?:WebRequest|RestMethod)|Net\.WebClient|\bHttpClient\b|\bhttp\.(?:Get|Post|NewRequest)|\breqwest\b|TcpStream|URLSession|curl_exec|node-fetch|\bundici\b|file_get_contents\s*\(\s*['\"]https?)",
    "",
    kinds=_CODEISH,
)
_rule(
    "cap-exec", "capability", "info", "Runs other programs",
    r"(?:subprocess\.|os\.(?:system|popen|exec[lv]p?e?|spawn\w*)\s*\(|child_process|\bexec(?:Sync|File)?\s*\(|\bspawn(?:Sync)?\s*\(|exec\.Command|Runtime\.getRuntime|ProcessBuilder|shell_exec|passthru|proc_open|Process\.Start|ShellExecute|CreateProcess|WinExec|Start-Process|Command::new|WScript\.Shell)",
    "",
    kinds=_CODEISH,
)
_rule(
    "cap-eval", "capability", "info", "Evaluates code at run time",
    r"(?:\beval\s*\(|(?<![.\w])exec\s*\(|new\s+Function\s*\(|\bvm\.runIn|importlib\.import_module|__import__\s*\(|\bctypes\.|VirtualAlloc|\bInvoke-Expression\b|\bIEX\b)",
    "",
    kinds=_CODEISH,
)
_rule(
    "cap-decode", "capability", "info", "Decodes embedded data",
    r"(?:b64decode|\batob\s*\(|Buffer\.from\s*\([^\n)]{0,120}['\"](?:base64|hex)['\"]|FromBase64String|base64\s+(?:-d|--decode)|zlib\.decompress|fromhex|unhexlify|fromCharCode|codecs\.decode|gzinflate|base64_decode)",
    "",
    kinds=_CODEISH,
)
_rule(
    "cap-env", "capability", "info", "Reads environment variables",
    r"(?:os\.environ|process\.env|\bgetenv\s*\(|\$env:|System\.getenv|os\.Getenv|std::env)",
    "",
    kinds=_CODEISH,
)
_rule(
    "cap-homedir", "capability", "info", "Reaches into the user's home / profile directory",
    r"(?:expanduser|homedir\s*\(\)|Path\.home\s*\(\)|USERPROFILE|APPDATA|\$HOME\b|os\.UserHomeDir)",
    "",
    kinds=_CODEISH,
)


# ---------------------------------------------------------------------------
# Prefilter
# ---------------------------------------------------------------------------
# Running ~70 regexes over every byte of a large repository is slow. Each rule
# below lists lowercase substrings, at least one of which must be present for
# the rule to possibly match; a plain substring test is orders of magnitude
# faster than the regex and lets most rules skip most files. Rules without an
# entry always run.

_PREFILTER: dict[str, tuple[str, ...]] = {
    "pipe-to-shell": ("curl", "wget", "fetch"),
    "shell-eval-download": ("curl", "wget"),
    "powershell-download-exec": ("iex", "invoke-expression"),
    "powershell-encoded": ("powershell",),
    "powershell-hidden-window": ("powershell",),
    "windows-lolbin-download": ("certutil", "bitsadmin", "mshta", "regsvr32", "rundll32"),
    "exec-remote-content": ("exec", "eval"),
    "exec-decoded": ("exec", "eval"),
    "pickle-remote": ("pickle", "dill", "marshal"),
    "inline-import-trick": ("__import__",),
    "js-eval-decoded": ("eval", "function"),
    "js-shell-download": ("curl", "wget", "powershell", "invoke-webrequest", "certutil", "bitsadmin"),
    "php-webshell": ("base64_decode", "gzinflate", "gzuncompress", "str_rot13", "$_post", "$_get", "$_request", "$_cookie"),
    "temp-executable": ("/tmp/", "/dev/shm/", "%temp%", "appdata", "env:temp"),
    "process-injection": ("virtualallocex", "writeprocessmemory", "createremotethread", "ntcreatethreadex", "queueuserapc", "rtlmovememory", "ntunmapviewofsection"),
    "reverse-shell": ("/dev/tcp/", "mkfifo", "socat", "nc ", "nc.", "nc\t", "ncat", "netcat"),
    "socket-shell": ("dup2", "pty.spawn", "/bin/sh", "/bin/bash", "cmd.exe", "proc_open"),
    "ssh-authorized-keys-write": ("authorized_keys",),
    "offensive-tooling": ("msfvenom", "meterpreter", "cobalt", "sliver-", "quasar", "asyncrat", "njrat", "remcos"),
    "discord-webhook": ("/webhooks/",),
    "telegram-bot-token": ("api.telegram.org",),
    "telegram-bot-api": ("api.telegram.org",),
    "env-dump": ("process.env", "os.environ", "printenv", "env |", "env|"),
    "curl-upload-secret": ("curl",),
    "ssh-key-access": (".ssh",),
    "cloud-credentials": (".aws", "gcloud", "application_default_credentials", ".azure", ".kube", ".docker", "169.254.169.254", "metadata.google"),
    "token-files": (".npmrc", ".pypirc", ".netrc", ".git-credentials"),
    "browser-credential-store": ("login data", "web data", "local state", "cookies.sqlite", "logins.json", "key3.db", "key4.db", "signons.sqlite", "user data", "cryptunprotectdata", "win32crypt", "os_crypt"),
    "discord-token-theft": ("local storage", "dqw4w9wgxcq", "\\w-]{"),
    "crypto-wallet-access": ("wallet.dat", "exodus", "electrum", "atomic", "coinomi", "jaxx", "guarda", "keystore", "nkbihfbeogae", "bfnaelmomeim", "hnfanknocfeo", "fhbohimaelbo"),
    "os-secret-store": ("find-generic-password", "find-internet-password", "login.keychain", "secret-tool", "/etc/shadow", "mimikatz", "sekurlsa", "lsass", "tdata", "loginusers.vdf", "ssfn"),
    "keylogging": ("getasynckeystate", "setwindowshookex", "pynput", "keyboard.on_", "cgeventtapcreate"),
    "clipboard-access": ("clipboard", "pyperclip", "pbpaste", "xclip"),
    "crypto-address-pattern": ("[13][", "0x[a-f", "bc1[", "[48]["),
    "screen-capture": ("imagegrab", "pyautogui", "mss.mss", "videocapture", "desktopcapturer"),
    "persistence-unix": ("crontab", "/etc/cron", "/var/spool/cron", "launchagents", "launchdaemons", "launchctl", "bashrc", "zshrc", "bash_profile", ".profile", "zprofile", "zshenv", "rc.local", "autostart"),
    "persistence-windows": ("currentversion", "schtasks", "startup", "scheduledtask", "binpath"),
    "persistence-systemd": ("systemd", "systemctl", "init.d"),
    "disable-security": ("mppreference", "disableantispyware", "disablerealtimemonitoring", "advfirewall", "windefend", "setenforce", "spctl", "csrutil", "com.apple.quarantine"),
    "anti-forensics": ("history", "histfile", "wevtutil", "clear-eventlog", "__file__", "sys.argv", "__filename", "process.argv", "%~f0"),
    "sandbox-detection": ("vboxservice", "vmtoolsd", "vboxguest", "sbiedll", "wine_get_version", "isdebuggerpresent", "checkremotedebuggerpresent", "qemu-ga"),
    "offscreen-code": (" " * 25, "\t" * 8, " \t \t", "\t \t "),
    "bidi-control": ("\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"),
    "cryptominer": ("stratum", "xmrig", "minerd", "cryptonight", "minexmr", "supportxmr", "nanopool", "2miners", "hashvault", "moneroocean", "nicehash"),
    "destructive-command": ("rm ", "rm\t", "mkfs.", "if=/dev/", "vssadmin", "wbadmin", "bcdedit", "cipher", "format ", ":()"),
    "charcode-string": ("fromcharcode", "chr(", "[char]", "\\u00"),
    "hidden-url-encoded": ("ahr0c", "//:ptth", "//:sptth", "68747470"),
    "split-url": ('"h"', "'h'", '"ht"', "'ht'", '"htt"', "'htt'", "hxxp"),
    "python-obfuscator": ("pyarmor", "lambda", "exec"),
    "shell-decode-exec": ("base64", "xxd", "openssl"),
    "batch-obfuscation": ("^", "[char]", "comspec", "programdata", "public:"),
    "custom-package-index": ("index-url", "registry"),
    "go-generate-shell": ("go:generate",),
    "cap-network": ("requests", "httpx", "aiohttp", "urllib", "http", "smtplib", "ftplib", "paramiko", "urlopen", "fetch", "axios", "sendbeacon", "net.", "socket", "curl", "wget", "invoke-", "webclient", "reqwest", "tcpstream", "urlsession", "undici", "file_get_contents"),
    "cap-exec": ("subprocess", "os.system", "os.popen", "os.exec", "os.spawn", "child_process", "exec", "spawn", "runtime.getruntime", "processbuilder", "passthru", "proc_open", "process.start", "shellexecute", "createprocess", "winexec", "start-process", "command::new", "wscript.shell"),
    "cap-eval": ("eval", "exec", "function", "vm.runin", "import_module", "__import__", "ctypes", "virtualalloc", "invoke-expression", "iex"),
    "cap-decode": ("b64decode", "atob", "buffer.from", "frombase64string", "base64", "zlib.decompress", "fromhex", "unhexlify", "fromcharcode", "codecs.decode", "gzinflate"),
    "cap-env": ("os.environ", "process.env", "getenv", "$env:", "std::env"),
    "cap-homedir": ("expanduser", "homedir", "path.home", "userprofile", "appdata", "$home", "userhomedir"),
}
assert set(_PREFILTER) <= {r.id for r in _RULES}, set(_PREFILTER) - {r.id for r in _RULES}


# ---------------------------------------------------------------------------
# External endpoints
# ---------------------------------------------------------------------------

_URL_RE = re.compile(r"\b(?:https?|wss?|ftp|sftp|tcp|udp)://[^\s'\"<>()\[\]{}\\,;`|^]+", re.IGNORECASE)
_HOST_PORT_RE = re.compile(
    r"(?:\b(?:connect|create_connection|createConnection|connect_ex|TcpClient|Socket)\s*\(\s*\(?\s*[\"']([\w.\-]{4,80})[\"']\s*,\s*(\d{2,5})"
    r"|Dial(?:Timeout|Context)?\s*\([^\n\"]{0,40}\"(?:tcp|udp)[46]?\"\s*,\s*\"([\w.\-]{4,80}):(\d{2,5})\""
    r"|[\"'`]((?:\d{1,3}\.){3}\d{1,3})(?::(\d{2,5}))?[\"'`]"
    r"|/dev/(?:tcp|udp)/([\w.\-]{4,80})/(\d{2,5}))"
)
_PACKAGE_URL_RE = re.compile(r"\.(?:tgz|tar\.gz|tar\.bz2|zip|whl|gem|crate|jar|git)(?:[?#]|$)", re.IGNORECASE)
_B64_URL_RE = re.compile(r"aHR0c(?:HM6Ly|DovL)[A-Za-z0-9+/]{4,}={0,2}")
_HEX_URL_RE = re.compile(r"68747470(?:73)?3a2f2f(?:[0-9a-f]{2}){3,}", re.IGNORECASE)
_REV_URL_RE = re.compile(r"[^\s'\"<>`]{4,200}//:s?ptth")

# flag -> (risk, why, domain suffixes)
_HOST_FLAGS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "request-catcher": (
        "high",
        "Throwaway endpoint for capturing whatever is sent to it",
        ("webhook.site", "requestbin.com", "requestbin.net", "pipedream.net", "requestcatcher.com",
         "interact.sh", "oast.fun", "oast.pro", "oast.live", "oast.site", "oast.online", "oast.me",
         "oastify.com", "burpcollaborator.net", "canarytokens.com", "beeceptor.com", "hookbin.com",
         "ptsv2.com", "postb.in", "dnslog.cn", "ceye.io"),
    ),
    "paste-site": (
        "medium",
        "Paste site, often used to host second-stage scripts",
        ("pastebin.com", "paste.ee", "hastebin.com", "ghostbin.com", "rentry.co", "rentry.org",
         "controlc.com", "dpaste.com", "dpaste.org", "justpaste.it", "0bin.net", "pastes.io",
         "textbin.net", "ix.io", "sprunge.us", "termbin.com", "privatebin.net", "paste.rs"),
    ),
    "file-drop": (
        "medium",
        "Anonymous file hosting, used to serve payloads and receive stolen files",
        ("transfer.sh", "file.io", "anonfiles.com", "0x0.st", "gofile.io", "catbox.moe",
         "bashupload.com", "temp.sh", "filebin.net", "mediafire.com", "mega.nz",
         "dl.dropboxusercontent.com", "cdn.discordapp.com", "media.discordapp.net",
         "pixeldrain.com", "sendspace.com", "workupload.com", "anonymfile.com", "store1.gofile.io"),
    ),
    "tunnel": (
        "medium",
        "Tunnelling service that exposes someone's private machine",
        ("ngrok.io", "ngrok-free.app", "ngrok.app", "ngrok.dev", "trycloudflare.com", "serveo.net",
         "localhost.run", "loca.lt", "localtunnel.me", "portmap.io", "playit.gg", "pagekite.me",
         "tunnelto.dev", "bore.pub", "telebit.cloud", "lhr.life"),
    ),
    "dynamic-dns": (
        "medium",
        "Dynamic DNS hostname, typical of home-hosted command servers",
        ("duckdns.org", "no-ip.com", "no-ip.org", "no-ip.biz", "ddns.net", "hopto.org", "zapto.org",
         "sytes.net", "dynu.com", "dynu.net", "afraid.org", "dyndns.org", "serveftp.com",
         "myftp.org", "servebeer.com", "redirectme.net", "servehttp.com"),
    ),
    "url-shortener": (
        "medium",
        "URL shortener hides the real destination",
        ("bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "goo.gl", "shorturl.at",
         "ow.ly", "t.ly", "tiny.cc", "rebrand.ly", "v.gd"),
    ),
    "chat-webhook": (
        "medium",
        "Chat platform API, a common channel for sending stolen data",
        ("api.telegram.org",),
    ),
    "ip-lookup": (
        "low",
        "Looks up this machine's public IP / location",
        ("ipify.org", "ipinfo.io", "ifconfig.me", "ifconfig.co", "icanhazip.com", "ip-api.com",
         "checkip.amazonaws.com", "ipapi.co", "geolocation-db.com", "wtfismyip.com", "myip.com",
         "ident.me", "ipecho.net"),
    ),
    "raw-code-host": (
        "low",
        "Serves raw files; code fetched from here can change after you review the repo",
        ("raw.githubusercontent.com", "gist.githubusercontent.com", "gist.github.com",
         "objects.githubusercontent.com", "gitlab.com", "bitbucket.org", "codeberg.org"),
    ),
    "free-hosting": (
        "low",
        "Free app hosting that anyone can stand up in minutes",
        ("vercel.app", "netlify.app", "herokuapp.com", "onrender.com", "repl.co", "replit.dev",
         "glitch.me", "pages.dev", "workers.dev", "web.app", "firebaseapp.com",
         "000webhostapp.com", "railway.app", "fly.dev", "pythonanywhere.com", "deno.dev",
         "surge.sh", "supabase.co", "firebaseio.com"),
    ),
}
_EXTRA_FLAG_INFO: dict[str, tuple[str, str]] = {
    "raw-ip": ("medium", "Hardcoded IP address instead of a domain name"),
    "onion": ("high", "Tor hidden service"),
    "abused-tld": ("low", "Top-level domain that is cheap or free and heavily abused"),
    "hidden-url": ("high", "This address was disguised in the source (base64 / hex / reversed)"),
    "discord-webhook": ("high", "Discord webhook, the most common drop point for stolen data"),
    "non-registry-package": ("medium", "Lockfile pulls a package from somewhere other than the official registry"),
    "local": ("info", "Local or private network address"),
    "common": ("info", "Well-known service"),
    "unrecognized": ("low", "Not on the list of well-known services"),
}
FLAG_DESCRIPTIONS: dict[str, str] = {
    **{flag: why for flag, (_, why, _) in _HOST_FLAGS.items()},
    **{flag: why for flag, (_, why) in _EXTRA_FLAG_INFO.items()},
}
_FLAG_RISK: dict[str, str] = {
    **{flag: risk for flag, (risk, _, _) in _HOST_FLAGS.items()},
    **{flag: risk for flag, (risk, _) in _EXTRA_FLAG_INFO.items()},
}

_ABUSED_TLDS = (".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".icu", ".click", ".zip", ".mov",
                ".cfd", ".sbs", ".cyou", ".buzz", ".monster", ".quest", ".rest")

_COMMON_SUFFIXES: tuple[str, ...] = (
    "github.com", "githubusercontent.com", "github.io", "githubassets.com", "npmjs.com", "npmjs.org",
    "yarnpkg.com", "pypi.org", "pythonhosted.org", "python.org", "golang.org", "go.dev",
    "crates.io", "docs.rs", "rust-lang.org", "rubygems.org", "maven.org", "apache.org",
    "gradle.org", "nuget.org", "packagist.org", "nodejs.org", "w3.org", "schema.org",
    "json-schema.org", "schemastore.org", "example.com", "example.org", "example.net",
    "google.com", "googleapis.com", "gstatic.com", "googlesource.com", "youtube.com", "youtu.be",
    "microsoft.com", "visualstudio.com", "azure.com", "windows.net", "live.com", "apple.com",
    "amazon.com", "amazonaws.com", "aws.amazon.com", "cloudflare.com", "jsdelivr.net",
    "unpkg.com", "cdnjs.cloudflare.com", "mozilla.org", "wikipedia.org", "stackoverflow.com",
    "stackexchange.com", "opensource.org", "creativecommons.org", "gnu.org", "spdx.org",
    "shields.io", "badge.fury.io", "travis-ci.org", "travis-ci.com", "circleci.com",
    "codecov.io", "coveralls.io", "readthedocs.io", "readthedocs.org", "docker.com", "docker.io",
    "ghcr.io", "quay.io", "kubernetes.io", "k8s.io", "debian.org", "ubuntu.com", "archlinux.org",
    "fedoraproject.org", "redhat.com", "kernel.org", "sourceforge.net", "twitter.com", "x.com",
    "linkedin.com", "facebook.com", "reddit.com", "medium.com", "discord.gg", "slack.com",
    "openai.com", "anthropic.com", "openrouter.ai", "huggingface.co", "pytorch.org",
    "tensorflow.org", "reactjs.org", "react.dev", "vuejs.org", "angular.io", "nextjs.org",
    "vercel.com", "netlify.com", "heroku.com", "typescriptlang.org", "eslint.org",
    "prettier.io", "babeljs.io", "webpack.js.org", "vitejs.dev", "tailwindcss.com",
    "getbootstrap.com", "jquery.com", "fontawesome.com", "sentry.io", "stripe.com", "paypal.com",
    "letsencrypt.org", "ietf.org", "iana.org", "unicode.org", "oracle.com", "java.com",
    "jetbrains.com", "kotlinlang.org", "swift.org", "android.com", "flutter.dev", "dart.dev",
    "pub.dev", "php.net", "ruby-lang.org", "djangoproject.com", "palletsprojects.com",
    "fastapi.tiangolo.com", "pydantic.dev", "sqlalchemy.org", "postgresql.org", "mysql.com",
    "mongodb.com", "redis.io", "sqlite.org", "nginx.org", "nginx.com", "contributor-covenant.org",
    "keepachangelog.com", "semver.org", "editorconfig.org", "git-scm.com", "gitlab.io",
    "bitbucket.io", "npm.im", "localhost",
)
_REGISTRY_SUFFIXES: tuple[str, ...] = (
    "registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "files.pythonhosted.org",
    "crates.io", "static.crates.io", "rubygems.org", "proxy.golang.org", "repo.maven.apache.org",
    "repo1.maven.org", "packagist.org", "nuget.org", "npm.pkg.github.com", "github.com",
    "codeload.github.com", "npmjs.com", "opencollective.com", "tidelift.com", "sum.golang.org",
    "pub.dev", "hex.pm", "repo.hex.pm", "api.github.com", "nixos.org", "jsr.io", "npm.jsr.io",
)

_MAX_RISK_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}


def _suffix_match(host: str, suffixes: tuple[str, ...]) -> bool:
    return any(host == s or host.endswith("." + s) for s in suffixes)


def _classify_host(host: str, url: str) -> tuple[tuple[str, ...], str]:
    flags: list[str] = []
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None:
        if ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast or ip.is_reserved:
            flags.append("local")
        else:
            flags.append("raw-ip")
    else:
        if host.endswith(".onion") or ".onion." in host:
            flags.append("onion")
        for flag, (_, _, suffixes) in _HOST_FLAGS.items():
            if _suffix_match(host, suffixes):
                flags.append(flag)
        if "/api/webhooks/" in url and _suffix_match(host, ("discord.com", "discordapp.com")):
            flags.append("discord-webhook")
        if host.endswith(_ABUSED_TLDS):
            flags.append("abused-tld")
        if not flags:
            if _suffix_match(host, _COMMON_SUFFIXES) or host.endswith((".local", ".internal", ".test", ".invalid", ".localhost")):
                flags.append("common")
            else:
                flags.append("unrecognized")

    risk = max((_FLAG_RISK[f] for f in flags), key=lambda r: _MAX_RISK_RANK[r])
    return tuple(flags), risk


def _clean_host(raw: str) -> str | None:
    host = raw.strip().strip(".").lower()
    if not host or len(host) > 120 or any(c in host for c in "$%{}<>*@ _"):
        return None
    if host == "localhost":
        return host
    if "." not in host:
        return None
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = host.split(".")
    if not all(re.fullmatch(r"[a-z0-9-]{1,63}", label) for label in labels):
        return None
    if not re.fullmatch(r"[a-z]{2,24}|xn--[a-z0-9-]+", labels[-1]):
        return None
    return host


def _plausible_public_ip(text: str) -> bool:
    """Quoted dotted quads are often version numbers; keep only believable IPs."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    if ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast or ip.is_reserved:
        return False
    octets = [int(p) for p in text.split(".")]
    return octets[0] >= 1 and max(octets) >= 20 and text not in {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"}


def _url_host(url: str) -> str | None:
    try:
        return _clean_host(urlsplit(url).hostname or "")
    except ValueError:
        return None


class _Lines:
    def __init__(self, content: str) -> None:
        self._starts = [0]
        find = content.find
        pos = find("\n")
        while pos != -1:
            self._starts.append(pos + 1)
            pos = find("\n", pos + 1)

    def at(self, offset: int) -> tuple[int, int]:
        idx = bisect.bisect_right(self._starts, offset) - 1
        return idx + 1, offset - self._starts[idx]


_WS_RUN = re.compile(r"[ \t]{12,}")


def _snippet(content: str, start: int, end: int) -> str:
    line_start = content.rfind("\n", 0, start) + 1
    line_end = content.find("\n", end)
    if line_end == -1:
        line_end = len(content)
    lo = max(line_start, start - 90)
    hi = min(line_end, max(end, start + 60) + 110)
    text = content[lo:hi]
    text = _WS_RUN.sub(lambda m: f" ⟪{len(m.group(0))} spaces⟫ ", text).strip()
    if len(text) > 300:
        text = text[:300] + "…"
    return ("…" if lo > line_start else "") + text + ("…" if hi < line_end else "")


def _extract_endpoints(content: str, lines: _Lines, kind: FileKind, lockfile: bool) -> list[EndpointHit]:
    hits: list[EndpointHit] = []
    seen: set[tuple[str, int]] = set()

    def add(host: str | None, url: str, offset: int, extra: tuple[str, ...] = ()) -> None:
        if host is None or len(hits) >= MAX_URLS_PER_FILE:
            return
        if lockfile:
            # Only package sources matter here; lockfiles also quote funding
            # and advisory links, which are not where code comes from.
            if _suffix_match(host, _REGISTRY_SUFFIXES) or not _PACKAGE_URL_RE.search(url):
                return
            extra = extra + ("non-registry-package",)
        line, col = lines.at(offset)
        if (host, line) in seen:
            return
        seen.add((host, line))
        flags, risk = _classify_host(host, url)
        if extra:
            flags = tuple(f for f in flags if f not in ("common", "unrecognized")) + extra
            risk = max((_FLAG_RISK[f] for f in flags), key=lambda r: _MAX_RISK_RANK[r])
        hits.append(EndpointHit(host=host, url=url[:200], line=line, col=col, flags=flags, risk=risk))

    count = 0
    for m in _URL_RE.finditer(content):
        count += 1
        if count > MAX_URLS_PER_FILE * 5:
            break
        url = m.group(0).rstrip(".,:;'\"!?)")
        add(_url_host(url), url, m.start())

    if kind.kind not in ("doc", "data"):
        for m in _HOST_PORT_RE.finditer(content):
            host = m.group(1) or m.group(3) or m.group(5) or m.group(7)
            port = m.group(2) or m.group(4) or m.group(6) or m.group(8)
            if m.group(5) and not _plausible_public_ip(host):
                continue
            cleaned = _clean_host(host)
            if cleaned:
                add(cleaned, f"{cleaned}:{port}" if port else cleaned, m.start())

    # Disguised URLs: decode them so the real destination shows up in the inventory.
    has_reversed = "//:ptth" in content or "//:sptth" in content
    for m in _B64_URL_RE.finditer(content) if "aHR0c" in content else ():
        token = m.group(0).rstrip("=")
        try:
            decoded = base64.b64decode(token + "=" * (-len(token) % 4), validate=False).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            continue
        um = _URL_RE.match(decoded)
        if um:
            add(_url_host(um.group(0)), um.group(0), m.start(), ("hidden-url",))
    for m in _HEX_URL_RE.finditer(content) if "68747470" in content else ():
        try:
            decoded = bytes.fromhex(m.group(0)).decode("utf-8", "replace")
        except ValueError:
            continue
        um = _URL_RE.match(decoded)
        if um:
            add(_url_host(um.group(0)), um.group(0), m.start(), ("hidden-url",))
    for m in _REV_URL_RE.finditer(content) if has_reversed else ():
        decoded = m.group(0)[::-1]
        um = _URL_RE.match(decoded)
        if um:
            add(_url_host(um.group(0)), um.group(0), m.start(), ("hidden-url",))
    return hits


# ---------------------------------------------------------------------------
# File-aware checks
# ---------------------------------------------------------------------------

_NPM_AUTO_SCRIPTS = ("preinstall", "install", "postinstall", "prepare", "preuninstall", "postuninstall")
_NPM_BENIGN_RE = re.compile(
    r"^\s*(?:npx\s+|pnpm\s+(?:exec\s+|dlx\s+)?|yarn\s+(?:run\s+)?|npm\s+(?:run|exec)\s+)?"
    r"(?:husky|patch-package|node-gyp|prebuild-install|node-pre-gyp|ngcc|electron-builder|"
    r"electron-rebuild|opencollective|is-ci|only-allow|tsc|prisma|nuxt|lefthook|simple-git-hooks|"
    r"playwright|build|compile|lint|test|bob|tsup|rollup|vite|webpack|svelte-kit|expo|pod-install|"
    r"lerna|turbo|nx|ts-patch|panda|msw|cypress|puppeteer|npm-run-all|run-s|run-p)\b",
    re.IGNORECASE,
)
_NPM_DANGER_RE = re.compile(
    r"(?:\bcurl\b|\bwget\b|https?://|node\s+(?:-e|--eval)\b|python[23]?\s+-c\b|base64|\beval\b|"
    r"powershell|\|\s*(?:ba)?sh\b|\bnc\b|/dev/tcp|\bbash\s+-c\b|>\s*/dev/null\s+2>&1\s*&)",
    re.IGNORECASE,
)
_SCRIPT_PATH_RE = re.compile(r"(?:node|python[23]?|bash|sh|ts-node|tsx|deno\s+run|bun(?:\s+run)?)\s+((?:\./)?[\w./\-]+\.(?:c?js|mjs|ts|py|sh))")
_SETUP_HOOK_RE = re.compile(r"\bcmdclass\b|class\s+\w+\s*\(\s*(?:\w+\.)*(?:install|develop|build_py|build_ext|egg_info|sdist|bdist_egg)\s*\)")
_SETUP_ACTION_RE = re.compile(r"urlopen|\brequests\.|\bsocket\.|\bsubprocess\b|os\.system|os\.popen|(?<![.\w])exec\s*\(|b64decode|\burllib\b|\bhttpx\b")


def _first_line_of(content: str, needle: str) -> int:
    pos = content.find(needle)
    return content.count("\n", 0, pos) + 1 if pos >= 0 else 1


def _check_package_json(content: str, scan: FileScan, referenced: dict[str, str]) -> None:
    try:
        data = json.loads(content)
    except (json.JSONDecodeError, RecursionError):
        return
    if not isinstance(data, dict):
        return
    base = scan.path.rsplit("/", 1)[0] + "/" if "/" in scan.path else ""
    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for name in _NPM_AUTO_SCRIPTS:
            cmd = scripts.get(name)
            if not isinstance(cmd, str) or not cmd.strip():
                continue
            if _NPM_DANGER_RE.search(cmd):
                severity, extra = "high", " It downloads, decodes or evaluates something inline."
            elif _NPM_BENIGN_RE.search(cmd):
                severity, extra = "low", " It calls a well-known build tool."
            else:
                severity, extra = "medium", " Check what the script it calls actually does."
            scan.indicators.append(
                Indicator(
                    rule_id=f"npm-{name}", category="install_hook", severity=severity,
                    title=f"npm '{name}' script runs automatically",
                    why=f"npm executes this on your machine during `npm install`, before you have run anything yourself.{extra}",
                    line=_first_line_of(content, f'"{name}"'), col=0,
                    snippet=f'"{name}": "{cmd[:240]}"',
                )
            )
            for m in _SCRIPT_PATH_RE.finditer(cmd):
                target = (base + m.group(1).removeprefix("./")).lstrip("/")
                referenced[target] = f"This file is executed automatically by the npm '{name}' script in {scan.path}."
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for dep, spec in deps.items():
            if isinstance(spec, str) and re.match(r"(?:https?://|git\+|git://|github:|[\w-]+/[\w.-]+(?:#|$))", spec) and not spec.startswith(("workspace:", "file:", "link:", "npm:")):
                scan.indicators.append(
                    Indicator(
                        rule_id="npm-url-dependency", category="install_hook",
                        severity="medium" if spec.startswith("http") else "low",
                        title="Dependency installed from a URL instead of the npm registry",
                        why="The package comes from a location its owner can change at will, with no registry review or version pinning.",
                        line=_first_line_of(content, f'"{dep}"'), col=0,
                        snippet=f'"{dep}": "{spec[:200]}"',
                    )
                )


def _check_setup_py(content: str, scan: FileScan) -> None:
    hook = _SETUP_HOOK_RE.search(content)
    action = _SETUP_ACTION_RE.search(content)
    if not (hook or action):
        return
    if hook and action:
        severity, title = "high", "setup.py overrides an install command and makes network / process calls"
    elif hook:
        severity, title = "medium", "setup.py overrides an install command"
    else:
        severity, title = "medium", "setup.py makes network or process calls"
    m = action or hook
    assert m is not None
    scan.indicators.append(
        Indicator(
            rule_id="setup-py-hook", category="install_hook", severity=severity, title=title,
            why="setup.py runs on your machine during `pip install`. Anything beyond describing the package deserves a close look.",
            line=content.count("\n", 0, m.start()) + 1, col=0, snippet=_snippet(content, m.start(), m.end()),
        )
    )


_AUTORUN_CHECKS: list[tuple[re.Pattern[str], re.Pattern[str], str, str, str]] = [
    (
        re.compile(r"(^|/)\.vscode/tasks\.json$"),
        re.compile(r"\"runOn\"\s*:\s*\"folderOpen\""),
        "high", "VS Code task runs automatically when the folder is opened",
        "Opening the repo in VS Code (and trusting the workspace) runs this task without you starting it.",
    ),
    (
        re.compile(r"(^|/)\.devcontainer/[^/]*\.json$|(^|/)\.?devcontainer\.json$"),
        re.compile(r"\"(?:initializeCommand|onCreateCommand|postCreateCommand|postStartCommand|postAttachCommand)\"\s*:"),
        "low", "Dev container runs commands automatically",
        "These commands run when the dev container / Codespace starts. initializeCommand runs on your host machine.",
    ),
    (
        re.compile(r"(^|/)(\.mcp\.json|\.cursor/mcp\.json|\.claude/settings(\.local)?\.json|\.vscode/mcp\.json)$"),
        re.compile(r"\"(?:command|hooks)\"\s*:"),
        "medium", "AI coding-agent config launches commands",
        "Opening this repo with an AI coding agent can start these commands (MCP servers or hooks) on your machine.",
    ),
    (
        re.compile(r"\.pth$"),
        re.compile(r"^\s*import\s", re.MULTILINE),
        "high", ".pth file executes code at Python startup",
        "A line starting with 'import' in a .pth file runs every time Python starts, in any project.",
    ),
    (
        re.compile(r"(^|/)(sitecustomize|usercustomize)\.py$"),
        re.compile(r"\S"),
        "medium", "sitecustomize / usercustomize runs on every Python start",
        "Python imports this file automatically on startup.",
    ),
    (
        re.compile(r"(^|/)build\.rs$"),
        re.compile(r"Command::new|TcpStream|\breqwest\b|\bureq\b|\bcurl\b"),
        "medium", "Cargo build script runs commands or uses the network",
        "build.rs executes on your machine during `cargo build`.",
    ),
    (
        re.compile(r"(^|/)\.gitattributes$"),
        re.compile(r"\bfilter\s*=\s*(?!lfs\b)\w+"),
        "low", "Custom git filter",
        "Git filters run a command on checkout if the matching driver is configured.",
    ),
]


def _file_aware_checks(scan: FileScan, content: str, referenced: dict[str, str]) -> None:
    lower = scan.path.lower()
    name = lower.rsplit("/", 1)[-1]
    if name == "package.json":
        _check_package_json(content, scan, referenced)
    elif name == "setup.py":
        _check_setup_py(content, scan)
    for path_re, body_re, severity, title, why in _AUTORUN_CHECKS:
        if not path_re.search(lower):
            continue
        m = body_re.search(content)
        if m:
            scan.indicators.append(
                Indicator(
                    rule_id="autorun-" + re.sub(r"\W+", "-", title.lower())[:40], category="install_hook",
                    severity=severity, title=title, why=why,
                    line=content.count("\n", 0, m.start()) + 1, col=0,
                    snippet=_snippet(content, m.start(), m.end()),
                )
            )


# ---------------------------------------------------------------------------
# Binary files
# ---------------------------------------------------------------------------

_EXEC_MAGIC: list[tuple[bytes, str]] = [
    (b"MZ", "Windows executable (PE)"),
    (b"\x7fELF", "Linux executable (ELF)"),
    (b"\xfe\xed\xfa\xce", "macOS executable (Mach-O)"),
    (b"\xfe\xed\xfa\xcf", "macOS executable (Mach-O)"),
    (b"\xce\xfa\xed\xfe", "macOS executable (Mach-O)"),
    (b"\xcf\xfa\xed\xfe", "macOS executable (Mach-O)"),
    (b"\xca\xfe\xba\xbe", "Java class or macOS universal binary"),
    (b"\x00asm", "WebAssembly module"),
    (b"\xd0\xcf\x11\xe0", "Windows installer / legacy Office document (OLE)"),
    (b"MSCF", "Windows cabinet archive"),
    (b"dex\n", "Android bytecode (DEX)"),
]
_ARCHIVE_MAGIC: list[tuple[bytes, str]] = [
    (b"PK\x03\x04", "ZIP archive"),
    (b"Rar!", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"\x1f\x8b", "gzip archive"),
    (b"BZh", "bzip2 archive"),
    (b"\xfd7zXZ", "xz archive"),
]
_EXEC_EXTS = {
    ".exe", ".dll", ".scr", ".com", ".sys", ".msi", ".so", ".dylib", ".bin", ".elf", ".o",
    ".a", ".lib", ".class", ".pyd", ".node", ".wasm", ".dex", ".ko", ".efi", ".cpl", ".ocx",
    ".drv", ".app", ".out", ".obj", ".pdb", ".msp", ".cab",
}
_RISKY_BINARY_EXTS = {
    ".lnk": "Windows shortcut (can run arbitrary commands)",
    ".scr": "Windows screensaver executable",
    ".pif": "Windows program information file (executable)",
    ".docm": "Word document with macros",
    ".xlsm": "Excel workbook with macros",
    ".pptm": "PowerPoint with macros",
    ".xll": "Excel add-in (native code)",
    ".chm": "Compiled HTML help (can run scripts)",
    ".iso": "Disk image",
    ".img": "Disk image",
    ".dmg": "macOS disk image",
    ".pkg": "macOS installer package",
    ".deb": "Debian package",
    ".rpm": "RPM package",
    ".appimage": "Linux AppImage executable",
    ".apk": "Android app package",
    ".ipa": "iOS app package",
    ".jar": "Java archive (executable)",
    ".war": "Java web archive",
    ".pyc": "Compiled Python bytecode",
    ".pyo": "Compiled Python bytecode",
    ".whl": "Python wheel",
    ".nupkg": "NuGet package",
    ".vsix": "VS Code extension package",
    ".crx": "Chrome extension package",
    ".xpi": "Firefox extension package",
}
_ZIP_CONTAINER_EXTS = {
    ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub", ".jar", ".war", ".apk",
    ".ipa", ".whl", ".nupkg", ".vsix", ".crx", ".xpi", ".docm", ".xlsm", ".pptm", ".aar",
    ".kmz", ".sketch", ".fig", ".xd", ".3mf", ".usdz", ".egg",
}


def _scan_binary(f: RepoFile, scan: FileScan) -> None:
    head = f.head
    name = f.path.rsplit("/", 1)[-1].lower()
    dot = name.rfind(".")
    ext = name[dot:] if dot > 0 else ""

    def add(rule_id: str, severity: str, title: str, why: str) -> None:
        scan.indicators.append(
            Indicator(
                rule_id=rule_id, category="suspicious_binary", severity=severity, title=title, why=why,
                line=0, col=0, snippet=f"{f.path} ({f.size:,} bytes)",
            )
        )

    exec_type = next((label for magic, label in _EXEC_MAGIC if head.startswith(magic)), None)
    archive_type = next((label for magic, label in _ARCHIVE_MAGIC if head.startswith(magic)), None)

    if exec_type:
        if ext and ext not in _EXEC_EXTS and ext not in _RISKY_BINARY_EXTS and ext not in {".doc", ".xls", ".ppt", ".msg", ".db"}:
            add(
                "binary-disguised", "high", f"{exec_type} disguised with a '{ext}' extension",
                "The file's contents are an executable but its name claims otherwise. That mismatch is deliberate concealment.",
            )
        elif not (head.startswith(b"\xd0\xcf\x11\xe0") and ext in {".doc", ".xls", ".ppt", ".msg", ".db"}):
            add(
                "binary-executable", "medium", f"Prebuilt {exec_type} committed to the repo",
                "Compiled binaries cannot be reviewed as source. You are trusting that this was built from the code shown, and nothing verifies that.",
            )
        return
    if ext in (".pyc", ".pyo") and "__pycache__/" in f.path:
        add("binary-pycache", "low", "Python bytecode cache committed to the repo",
            "Bytecode is what Python actually loads when it is newer than the source, and it cannot be read as source.")
        return
    if archive_type:
        encrypted = head.startswith(b"PK\x03\x04") and len(head) >= 8 and bool(head[6] & 0x01)
        if encrypted:
            add(
                "archive-encrypted", "high", "Password-protected ZIP archive",
                "Encryption stops GitHub and antivirus from inspecting the contents. This is the standard packaging for malware distributed through repos.",
            )
        elif ext in _RISKY_BINARY_EXTS:
            add("binary-package", "medium", f"{_RISKY_BINARY_EXTS[ext]} committed to the repo",
                "Packaged executables cannot be reviewed as source.")
        elif ext not in _ZIP_CONTAINER_EXTS:
            add(
                "archive-opaque", "low", f"{archive_type} committed to the repo",
                "The contents of this archive were not unpacked or scanned.",
            )
        return
    if ext in _RISKY_BINARY_EXTS:
        add("binary-package", "medium", f"{_RISKY_BINARY_EXTS[ext]} committed to the repo",
            "This file type can execute code and cannot be reviewed as source.")
    elif ext in _EXEC_EXTS:
        add("binary-executable", "medium", f"Binary '{ext}' file committed to the repo",
            "Compiled binaries cannot be reviewed as source.")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

_ENDPOINT_FLAG_CATEGORY = {
    "request-catcher": "data_exfiltration",
    "discord-webhook": "data_exfiltration",
    "chat-webhook": "data_exfiltration",
}
_OBFUSCATOR_IDENT_RE = re.compile(r"\b_0x[a-f0-9]{4,6}\b")


def _lower(severity: str) -> str:
    return _RANK_TO_SEVERITY[max(SEVERITY_RANK[severity] - 1, 1)]


def scan_file(f: RepoFile, referenced: dict[str, str]) -> FileScan:
    """Scan one file. ``referenced`` collects paths that manifests execute
    automatically, so those files can be prioritised for AI review."""
    kind = classify(f.path, f.content)
    scan = FileScan(path=f.path, size=f.size, kind=kind)

    if f.content is None:
        if f.is_binary:
            scan.kind = FileKind("other", "Binary", kind.vendored, False)
            _scan_binary(f, scan)
        _finalise(scan)
        return scan

    content = f.content
    lines = _Lines(content)
    lockfile = kind.language == "Lockfile"
    scan.endpoints = _extract_endpoints(content, lines, kind, lockfile)

    if kind.kind != "data":
        lowered = content.lower()
        for rule in _RULES:
            if rule.kinds is not None and kind.kind not in rule.kinds:
                continue
            needles = _PREFILTER.get(rule.id)
            if needles is not None and not any(n in lowered for n in needles):
                continue
            indicator: Indicator | None = None
            for m in rule.pattern.finditer(content):
                line, col = lines.at(m.start())
                if indicator is None:
                    severity = rule.severity
                    if kind.kind == "doc" and not rule.doc_full_severity and severity != "info":
                        severity = _lower(severity)
                    indicator = Indicator(
                        rule_id=rule.id, category=rule.category, severity=severity, title=rule.title,
                        why=rule.why, line=line, col=col, snippet=_snippet(content, m.start(), m.end()),
                        count=0,
                    )
                indicator.count += 1
                if len(indicator.positions) < MAX_HITS_PER_RULE:
                    indicator.positions.append((line, col))
                    indicator.lines.append(line)
                elif indicator.count >= 50 or rule.severity == "info":
                    break
            if indicator is not None:
                scan.indicators.append(indicator)

        if len(_OBFUSCATOR_IDENT_RE.findall(content[:400_000])) >= 8:
            m = _OBFUSCATOR_IDENT_RE.search(content)
            assert m is not None
            line, col = lines.at(m.start())
            scan.indicators.append(
                Indicator(
                    rule_id="js-obfuscator", category="obfuscation", severity="high",
                    title="Machine-obfuscated JavaScript",
                    why="Identifiers like _0x3fa2 are the output of javascript-obfuscator. Source repos have no reason to ship unreadable code.",
                    line=line, col=col, snippet=_snippet(content, m.start(), m.end()),
                    lines=[line], positions=[(line, col)],
                )
            )

        _file_aware_checks(scan, content, referenced)

    # Flagged endpoints become indicators so the file is prioritised and the
    # AI is told which address to look at.
    seen_hosts: set[str] = set()
    for ep in scan.endpoints:
        if ep.risk in ("info", "low") or ep.host in seen_hosts:
            continue
        if kind.kind == "doc" and ep.risk != "high":
            continue
        seen_hosts.add(ep.host)
        flag = max(ep.flags, key=lambda fl: _MAX_RISK_RANK[_FLAG_RISK.get(fl, "info")])
        scan.indicators.append(
            Indicator(
                rule_id=f"endpoint-{flag}",
                category=_ENDPOINT_FLAG_CATEGORY.get(flag, "suspicious_endpoint"),
                severity=ep.risk,
                title=f"Contacts {ep.host}",
                why=FLAG_DESCRIPTIONS.get(flag, "") + ".",
                line=ep.line, col=ep.col, snippet=ep.url, lines=[ep.line], positions=[(ep.line, ep.col)],
            )
        )

    _combination_checks(scan)
    _finalise(scan)
    return scan


def _combination_checks(scan: FileScan) -> None:
    ids = {i.rule_id for i in scan.indicators}
    cats = {i.category for i in scan.indicators if SEVERITY_RANK[i.severity] >= 2}
    has_net = "cap-network" in ids or any(i.rule_id.startswith("endpoint-") for i in scan.indicators)

    def anchor(*rule_ids: str) -> Indicator:
        return next(i for i in scan.indicators if i.rule_id in rule_ids or i.category in rule_ids)

    if "credential_theft" in cats and has_net:
        a = anchor("credential_theft")
        scan.indicators.append(
            Indicator(
                rule_id="combo-credentials-network", category="data_exfiltration", severity="high",
                title="Reads credential stores and talks to the network in the same file",
                why="Collecting secrets and having a way to send them out is the whole recipe for a stealer.",
                line=a.line, col=a.col, snippet=a.snippet, lines=list(a.lines), positions=list(a.positions),
            )
        )
    if {"cap-decode", "cap-eval", "cap-network"} <= ids and scan.kind.kind != "doc":
        a = anchor("cap-eval")
        scan.indicators.append(
            Indicator(
                rule_id="combo-decode-eval-network", category="remote_code_execution", severity="medium",
                title="Decodes data, evaluates code and uses the network in the same file",
                why="Together these are the building blocks of a loader that fetches and runs a hidden payload.",
                line=a.line, col=a.col, snippet=a.snippet, lines=list(a.lines), positions=list(a.positions),
            )
        )
    if "clipboard-access" in ids and "crypto-address-pattern" in ids:
        a = anchor("clipboard-access")
        scan.indicators.append(
            Indicator(
                rule_id="combo-clipper", category="credential_theft", severity="high",
                title="Watches the clipboard for cryptocurrency addresses",
                why="This is how clipper malware replaces a copied wallet address with the attacker's.",
                line=a.line, col=a.col, snippet=a.snippet, lines=list(a.lines), positions=list(a.positions),
            )
        )


def _finalise(scan: FileScan) -> None:
    info_points = 0
    score = 0
    for ind in scan.indicators:
        if not ind.lines and ind.line:
            ind.lines = [ind.line]
            ind.positions = [(ind.line, ind.col)]
        if ind.severity == "info":
            info_points += 1
        else:
            score += _SCORE[ind.severity]
    score += min(info_points, 5)
    kind = scan.kind.kind
    if kind in ("manifest", "ci", "script"):
        score += 4
    elif kind == "code":
        score += 2
    scan.score = score
    scan.indicators.sort(key=lambda i: (-SEVERITY_RANK[i.severity], i.line))


def reportable(indicators: list[Indicator], minimum: str = "low") -> list[Indicator]:
    floor = SEVERITY_RANK[minimum]
    return [i for i in indicators if i.category != "capability" and SEVERITY_RANK[i.severity] >= floor]
