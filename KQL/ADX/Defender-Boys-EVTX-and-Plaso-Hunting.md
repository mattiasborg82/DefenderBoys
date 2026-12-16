# Hunting Windows forensic data in ADX with KQL

*Defender Boys · Incident response and threat hunting*

When an investigation starts with a folder of Windows event logs and a forensic timeline, the first challenge is finding a useful place to start. These Azure Data Explorer (ADX) queries help narrow the evidence to a set of accounts, hosts, and timestamps you can investigate. Start with a signal in the Windows logs, then use the timeline to see what happened around it.

## What goes into ADX

| Table | Source | What the queries use |
| --- | --- | --- |
| `WinEvents` | Windows `.evtx` files parsed with **EvtxECmd** | `TimeCreated`, `EventId`, `Computer`, mapped fields such as `UserName` and `RemoteHost`, and the event payload. |
| `Plaso` | A separate **Plaso / log2timeline** export with columns consistent with the `l2tcsv` format | Timestamp fields, `host`, `source`, `sourcetype`, `MACB`, and artifact details such as `filename` and `extra`. |

EvtxECmd uses event-specific maps to populate common columns. Check the original `Payload` when you need to verify what a mapped value represents for a particular event. If you load multiple EVTX exports, check which hosts and time ranges each table covers. Queries that read one table see that table’s coverage, and overlapping exports can inflate counts when combined with `union`. [EvtxECmd](https://github.com/EricZimmerman/evtx) · [Plaso l2tcsv format](https://plaso.readthedocs.io/en/stable/sources/user/Output-format-l2tcsv.html)

## Windows event log hunts

| Hunt | What to look for |
| --- | --- |
| **Account, group, and directory changes** | Account creation, password resets, lockouts, privileged group membership changes, and directory changes involving delegation, SPNs, or Group Policy. Verify who made the change and which object was affected. |
| **Authentication activity** | Bursts of logon failures, a successful logon after failures, and Kerberos patterns consistent with AS-REP roasting or Kerberoasting. Check the source IP, target account, and whether the activity fits normal authentication patterns. |
| **Directory replication and object access** | Event `4662` matches on replication-related rights and bursts of audited directory object access. Check the account and its expected role. These are starting points for investigating possible DCSync or enumeration. |
| **Process execution and remote staging** | Event `4688` command lines associated with suspicious tools or access to `NTDS.dit` and shadow copies, plus event `5145` matches involving administrative shares and file extensions of interest. For share activity, inspect the requested access and corroborate any suspected file transfer. |
| **Log and audit changes** | Security log clearing, event logging interruptions, and changes to audit policy. Check the surrounding events and any planned maintenance. |

The process hunts depend on Audit Process Creation and command-line logging. Event `4662` coverage also depends on directory access auditing and the relevant object SACL. Check those prerequisites and the collected time range before drawing conclusions from an empty result. [Microsoft event 4688 reference](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4688) · [Microsoft event 4662 reference](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4662)

## Plaso timeline pivots

| Pivot | What it helps you investigate |
| --- | --- |
| **Execution and persistence** | PowerShell and CMD activity, Base64 candidates in encoded PowerShell commands, execution-related artifacts, and references to Run keys, services, scheduled tasks, or WMI persistence. |
| **Downloads, remote access, and potential exfiltration** | Browser artifacts, remote access and tunneling tools, transfer utilities, and archives associated with paths of interest. Compare timestamps and corroborate a suspected transfer with network or destination-side evidence. |
| **File creation and evidence removal** | New binaries or scripts in commonly writable paths, rare executable names, deletion artifacts, and references to log-clearing or cleanup tools. Open the underlying artifact to determine what the entry actually records. |

A tool name in timeline text can come from several artifact types. Check the source and event type before interpreting the hit as execution, file creation, or deletion.

## Example investigation

1. **Start with a successful logon after failures.** The query groups failures by mapped username and extracted IP over the queried data. It requires at least five failures and looks for a success within 30 minutes of the last one. Check the target account and IP in the raw events before treating the rows as a sequence.
2. **Pivot around the success.** Set `HitTime` in the Plaso query to the observed timestamp and narrow results to the relevant host. The supplied query returns 15 minutes on either side. Confirm the full timestamp was ingested, especially if the export has separate `date` and `time` columns.
3. **Build the sequence.** Look for new processes, downloads, file creation, or persistence changes. Correlate by host, account, logon ID where available, and timestamp. Record what each source supports and where telemetry is missing.

## Before running the queries

- Run each hunt as a separate block.
- Check the payload extraction against a few known events. The regular expressions assume a particular representation of the event payload, and a mapped `UserName` may represent different roles across event types. For correlation, verify that both sides use the intended account and have a usable source IP.
- Review scope and thresholds for each case. The administrator-focused replication variant filters on a hostname containing `DC` and an account name ending in `administrator`. The process hunt labeled “on DC” relies on the input table for host scope. The Kerberoasting hunt is focused on RC4 and applies count thresholds, so sparse requests and other encryption types can fall outside its results.
- Spot-check punctuation-heavy indicators, such as extensions, share names, and command switches, against actual records. Kusto’s `has_any` uses term matching. Use an appropriate substring or structured field comparison where the exact path or value matters. [Kusto string operators](https://learn.microsoft.com/en-us/azure/kusto/query/datatypes-string-operators)

## Query reference

Run each block separately. The EVTX normalization block defines a reusable variable. Pair it with a query that references `E`.

### Windows event log queries

#### 1. Account changes

```kusto
//Account changes
WinEvents
| extend EventID = toint(EventId)
| where EventID in (4720, 4722, 4723, 4724, 4725, 4726, 4738, 4740, 4767)
| project TimeCreated, Computer, EventID, UserName, MapDescription, PayloadData1, PayloadData2, PayloadData3, Payload
| order by TimeCreated desc
```

#### 2. Delegation changes

```kusto
//Delegation changes
WinEvents
| extend EventID = toint(EventId), Raw = tostring(Payload)
| where EventID == 5136
| where Raw has_any ("msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity", "servicePrincipalName", "userAccountControl")
| project TimeCreated, Computer, UserName, PayloadData1, PayloadData2, PayloadData3, PayloadData4, Payload
| order by TimeCreated desc
```

#### 3. Privileged group changes

```kusto
//Privileged group changes
WinEvents
| extend EventID = toint(EventId), Raw = tostring(Payload)
| where EventID in (4728, 4729, 4732, 4733, 4756, 4757)
| where Raw has_any ("Domain Admins", "Enterprise Admins", "Administrators", "Schema Admins", "Account Operators", "Backup Operators", "DnsAdmins")
| project TimeCreated, Computer, EventID, UserName, MapDescription, PayloadData1, PayloadData2, PayloadData3, Payload
| order by TimeCreated desc
```

#### 4. GPO changes

```kusto
//GPO changes
WinEvents
| extend EventID = toint(EventId), Raw = tostring(Payload)
| where EventID in (5136, 5137, 5139, 5141, 4739)
| where Raw has_any ("groupPolicyContainer", "gPCFileSysPath", "gPCMachineExtensionNames", "gPCUserExtensionNames", "Policies", "nTSecurityDescriptor")
| project TimeCreated, Computer, EventID, UserName, PayloadData1, PayloadData2, PayloadData3, PayloadData4, Payload
| order by TimeCreated desc
```

#### 5. Suspicious file access over network shares/Remote admin share staging

```kusto
//Suspicious file access over network shares/Remote admin share staging
WinEvents
| extend EventID = toint(EventId), Raw = tostring(Payload)
| where EventID == 5145
| where Raw has_any ("ADMIN$", "C$", "IPC$")
| where Raw has_any (".exe", ".dll", ".bat", ".ps1", ".vbs", ".tmp", ".zip", ".7z")
| project TimeCreated, Computer, UserName, RemoteHost, PayloadData1, PayloadData2, PayloadData3, PayloadData4, Payload
| order by TimeCreated desc
```

#### 6. NTDS.dit / shadow copy dumping

```kusto
//NTDS.dit / shadow copy dumping
WinEvents
| extend EventID = toint(EventId), Raw = tostring(Payload)
| where EventID == 4688
| extend CommandLine = extract(@"CommandLine[^#]+#text"":""?([^"",}]+)", 1, Raw)
| where CommandLine has_any ("ntds.dit", "ntdsutil", " ifm ", "vssadmin", "diskshadow", "wbadmin", "esentutl", "GLOBALROOT")
| project TimeCreated, Computer, UserName, CommandLine, Payload
| order by TimeCreated desc
```

#### 7. Event log clearing / audit tampering

```kusto
//Event log clearing / audit tampering
WinEvents
| extend EventID = toint(EventId)
| where EventID in (1102, 1100, 1104, 1105, 4719, 4902, 4904, 4905, 4906, 4907, 4912)
| project TimeCreated, Computer, EventID, UserName, Provider, Channel, MapDescription, Payload
| order by TimeCreated desc
```

#### 8. Replication rights on DC-named hosts for administrator accounts

```kusto
WinEvents
| extend EventID = toint(EventId)
| where EventID in (4662)
| where Computer contains "DC"
| where PayloadData5 contains "0x100"
| where Payload contains "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}" or Payload contains "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"
     or Payload contains "{9923a32a-3607-11d2-b9be-0000f87a36b2}" or Payload contains "{89e95b76-444d-4c62-991a-0facbeda640c}" or Payload contains "Replicating Directory Changes all" or Payload contains "{19195a5b-6da0-11d0-afd3-00c04fd930c9}"
     | where UserName endswith "administrator"
```

#### 9. Suspicious process execution on DC

```kusto
//Suspicious process execution on DC
WinEvents
| extend EventID = toint(EventId), Raw = tostring(Payload)
| where EventID == 4688
| extend NewProcessName = extract(@"NewProcessName[^#]+#text"":""?([^"",}]+)", 1, Raw)
| extend CommandLine = extract(@"CommandLine[^#]+#text"":""?([^"",}]+)", 1, Raw)
| where CommandLine has_any (
"mimikatz", "sekurlsa", "lsadump", "dcsync", "secretsdump", "ntdsutil",
"vssadmin", "diskshadow", "procdump", "rundll32 comsvcs.dll",
"SharpHound", "BloodHound", "AdFind", "Invoke-BloodHound",
"lsassy", "crackmapexec", "netexec", "rubeus")
| project TimeCreated, Computer, UserName, NewProcessName, CommandLine, Payload
| order by TimeCreated desc
```

#### 10. Successful logon after failures

```kusto
//Successful logon after failures
let Failures = WinEvents
| extend EventID = toint(EventId), Raw = tostring(Payload)
| where EventID in (4625, 4771)
| extend IpAddress = extract(@"IpAddress[^#]+#text"":""?([^"",}]+)", 1, Raw)
| summarize FirstFail=min(TimeCreated), LastFail=max(TimeCreated), Failed=count() by UserName, IpAddress
| where Failed >= 5;
let Success = WinEvents
| extend EventID = toint(EventId), Raw = tostring(Payload)
| where EventID == 4624
| extend IpAddress = extract(@"IpAddress[^#]+#text"":""?([^"",}]+)", 1, Raw)
| project SuccessTime=TimeCreated, UserName, IpAddress, Raw;
Failures
| join kind=inner Success on UserName, IpAddress
| where SuccessTime between (LastFail .. LastFail + 30m)
| order by SuccessTime asc
```

#### 11. AS-REP roasting

```kusto
//AS-REP roasting
WinEvents
| extend EventID = toint(EventId), Raw = tostring(Payload)
| where EventID == 4768
| extend PreAuthType = extract(@"PreAuthType[^#]+#text"":""?([^"",}]+)", 1, Raw)
| extend IpAddress = extract(@"IpAddress[^#]+#text"":""?([^"",}]+)", 1, Raw)
| where PreAuthType in ("0", "-")
| summarize Count=count(), Users=make_set(UserName, 50) by bin(TimeCreated, 10m), IpAddress
| where Count > 3
| order by Count desc
```

#### 12. Kerberoasting

```kusto
//Kerberoasting
WinEvents
| extend EventID = toint(EventId), Raw = tostring(Payload)
| where EventID == 4769
| extend ServiceName = extract(@"ServiceName[^#]+#text"":""?([^"",}]+)", 1, Raw)
| extend TicketEncryptionType = extract(@"TicketEncryptionType[^#]+#text"":""?([^"",}]+)", 1, Raw)
| extend IpAddress = extract(@"IpAddress[^#]+#text"":""?([^"",}]+)", 1, Raw)
| where TicketEncryptionType in ("0x17", "23")
| where ServiceName !endswith "$"
| summarize Count=count(), Services=dcount(ServiceName), ServiceList=make_set(ServiceName, 25) by bin(TimeCreated, 10m), UserName, IpAddress
| where Count > 5 or Services > 3
| order by Count desc
```

#### 13. Password spray / brute force

```kusto
//Password spray / brute force
WinEvents
| extend EventID = toint(EventId), Raw = tostring(Payload)
| where EventID in (4625, 4771)
| extend IpAddress = extract(@"IpAddress[^#]+#text"":""?([^"",}]+)", 1, Raw)
| summarize Failed=count(), Users=dcount(UserName), UserList=make_set(UserName, 50) by bin(TimeCreated, 10m), IpAddress
| where Failed > 20 or Users > 10
| order by Failed desc
```

#### 14. Normalization block

```kusto
//Normalization block 
WinEvents
| extend EventID = toint(EventId)
| extend Time = todatetime(TimeCreated)
| extend Raw = tostring(Payload)
| extend SrcIp = extract(@"IpAddress[^#]+#text"":""?([^"",}]+)", 1, Raw)
| extend LogonType = extract(@"LogonType[^#]+#text"":""?([^"",}]+)", 1, Raw)
| extend CommandLine = extract(@"CommandLine[^#]+#text"":""?([^"",}]+)", 1, Raw)
| extend NewProcessName = extract(@"NewProcessName[^#]+#text"":""?([^"",}]+)", 1, Raw)
| extend SubjectLogonId = extract(@"SubjectLogonId[^#]+#text"":""?([^"",}]+)", 1, Raw)
| extend TargetUserName = extract(@"TargetUserName[^#]+#text"":""?([^"",}]+)", 1, Raw)
| extend ServiceName = extract(@"ServiceName[^#]+#text"":""?([^"",}]+)", 1, Raw)
| extend TicketEncryptionType = extract(@"TicketEncryptionType[^#]+#text"":""?([^"",}]+)", 1, Raw);
```

#### 15. DCSync / replication abuse

```kusto
//DCSync / replication abuse
WinEvents
| extend EventID = toint(EventId), Raw = tostring(Payload)
| where EventID == 4662
| where PayloadData5 has "0x100" or Raw has "0x100"
| where Raw has_any (
"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
"1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
"89e95b76-444d-4c62-991a-0facbeda640c")
| where UserName !endswith "$"
| project TimeCreated, Computer, UserName, PayloadData2, PayloadData3, PayloadData4, PayloadData5, Raw
| order by TimeCreated asc
```

#### 16. 4662 burst / LDAP or AD object enumeration

```kusto
//4662 burst / LDAP or AD object enumeration
WinEvents
| extend EventID = toint(EventId)
| where EventID == 4662
| summarize Events=count(), Objects=dcount(PayloadData3), Accesses=make_set(PayloadData5, 20) by bin(TimeCreated, 5m), UserName, Computer
| where Events > 100 or Objects > 50
| order by Events desc
```

### Plaso timeline queries

#### 17. Inspect the Plaso timeline schema

```kusto
let P =
Plaso
| extend TimeGenerated = ['date']
| extend Text = strcat(" ", tostring(short), " ", tostring(['desc']), " ", tostring(filename), " ", tostring(extra), " ", tostring(format), " ")
| extend TextLower = tolower(Text)
| extend Path = tostring(filename)
| extend IsFile = source =~ "FILE" or sourcetype has_any ("File stat", "NTFS file stat");
P
| take 10
```

#### 18. Broad keyword triage across timeline artifacts

```kusto
let P =
Plaso
| extend TimeGenerated = ['date']
| extend Text = strcat(" ", short, " ", ['desc'], " ", filename, " ", extra, " ", format, " ")
| extend TextLower = tolower(Text);
P
| where TextLower has_any (
"mimikatz","sekurlsa","lsadump","dcsync","rubeus","kerberoast","asreproast",
"sharphound","bloodhound","adfind","powerview","invoke-bloodhound",
"rclone","mega.nz","megasync","winscp","filezilla","pscp","scp.exe","sftp",
"ngrok","cloudflared","chisel","frpc","frps","ligolo","tailscale","zerotier",
"anydesk","screenconnect","connectwise","splashtop","teamviewer","rustdesk",
"cobaltstrike","beacon","sliver","havoc","brute rat","metasploit",
"procdump","comsvcs.dll","lsass","ntds.dit","vssadmin","diskshadow","esentutl",
"wevtutil cl","clear-eventlog","auditpol","fsutil usn deletejournal")
| project TimeGenerated, MACB, source, sourcetype, type, user, host, short, ['desc'], filename, extra
| order by TimeGenerated asc
```

#### 19. PowerShell and encoded commands with separate date and time fields

```kusto
//PowerShell execution and encoded commands
let P =
Plaso
| extend TimeGenerated = datetime_add("tick", tolong(time / 1tick), date)
| extend Text = strcat(" ", short, " ", ['desc'], " ", filename, " ", extra, " ")
| extend TextLower = tolower(Text);
P
| where TextLower has_any ("powershell", "pwsh", "-enc", "-encodedcommand", "frombase64string", "iex", "invoke-expression", "downloadstring", "webclient", "invoke-webrequest", "iwr ", "irm ")
| extend EncodedCandidate = extract(@"(?i)(?:-enc(?:odedcommand)?\s+)([A-Za-z0-9+/=]{20,})", 1, Text)
| project TimeGenerated, MACB, source, sourcetype, type, user, host, EncodedCandidate, short, ['desc'], filename
| order by TimeGenerated asc
```

#### 20. PowerShell and encoded commands with a combined timestamp

```kusto
//PowerShell execution and encoded commands
let P =
Plaso
| extend TimeGenerated = ['date']
| extend Text = strcat(" ", short, " ", ['desc'], " ", filename, " ", extra, " ")
| extend TextLower = tolower(Text);
P
| where TextLower has_any ("powershell", "pwsh", "-enc", "-encodedcommand", "frombase64string", "iex", "invoke-expression", "downloadstring", "webclient", "invoke-webrequest", "iwr ", "irm ")
| extend EncodedCandidate = extract(@"(?i)(?:-enc(?:odedcommand)?\s+)([A-Za-z0-9+/=]{20,})", 1, Text)
| project TimeGenerated, MACB, source, sourcetype, type, user, host, EncodedCandidate, short, ['desc'], filename
| order by TimeGenerated asc
```

#### 21. CMD suspicious commands

```kusto
//CMD suspicious commands
let P =
Plaso
| extend TimeGenerated = ['date']
| extend Text = strcat(" ", short, " ", ['desc'], " ", filename, " ", extra, " ")
| extend TextLower = tolower(Text);
P
| where TextLower has "cmd.exe" or TextLower has_any (" /c ", " /k ")
| where TextLower has_any (
"whoami","net user","net group","nltest","dsquery","setspn","ipconfig","route print",
"tasklist","quser","qwinsta","dir /s","copy ","xcopy","robocopy","del ","erase ",
"wevtutil","vssadmin","reg save","reg query","sc.exe","schtasks")
| project TimeGenerated, MACB, source, sourcetype, type, user, host, short, ['desc'], filename
| order by TimeGenerated asc
```

#### 22. C2 / tunneling / remote access tools

```kusto
//C2 / tunneling / remote access tools
let P =
Plaso
| extend TimeGenerated = ['date']
| extend Text = strcat(" ", short, " ", ['desc'], " ", filename, " ", extra, " ")
| extend TextLower = tolower(Text);
P
| where TextLower has_any (
"ngrok","cloudflared","cloudflare tunnel","chisel","frpc","frps","ligolo","socat",
"plink.exe","ssh.exe -r","reverse tunnel","tailscale","zerotier","wireguard",
"anydesk","teamviewer","screenconnect","connectwise","rustdesk","splashtop",
"beacon","cobaltstrike","sliver","havoc","mythic","metasploit")
| project TimeGenerated, MACB, source, sourcetype, type, user, host, short, ['desc'], filename, extra
| order by TimeGenerated asc
```

#### 23. Rclone and exfil tooling

```kusto
//Rclone and exfil tooling
let P =
Plaso
| extend TimeGenerated = ['date']
| extend Text = strcat(" ", short, " ", ['desc'], " ", filename, " ", extra, " ")
| extend TextLower = tolower(Text);
P
| where TextLower has_any (
"rclone","rclone.conf","mega.nz","megasync","winscp","filezilla","pscp.exe","scp.exe",
"sftp.exe","azcopy","aws.exe","gcloud","dropbox","onedrive","googledrive",
"curl.exe","wget.exe")
| project TimeGenerated, MACB, source, sourcetype, type, user, host, short, ['desc'], filename, extra
| order by TimeGenerated asc
```

#### 24. Archive creation before exfiltration

```kusto
//Archive creation before exfiltration
let P =
Plaso
| extend TimeGenerated = ['date']
| extend Text = strcat(" ", short, " ", ['desc'], " ", filename, " ", extra, " ")
| extend TextLower = tolower(Text);
P
| where TextLower has_any (".zip", ".7z", ".rar", ".tar", ".gz")
| where TextLower has_any ("users\\", "desktop", "documents", "downloads", "ntds.dit", "sysvol", "backup", "export", "dump")
| project TimeGenerated, MACB, source, sourcetype, type, user, host, short, ['desc'], filename, extra
| order by TimeGenerated asc
```

#### 25. NTDS.dit / registry hive dumping

```kusto
//NTDS.dit / registry hive dumping
let P =
Plaso
| extend TimeGenerated = ['date']
| extend Text = strcat(" ", short, " ", ['desc'], " ", filename, " ", extra, " ")
| extend TextLower = tolower(Text);
P
| where TextLower has_any (
"ntds.dit","\\system32\\config\\sam","\\system32\\config\\security",
"\\system32\\config\\system","ntdsutil","ifm","vssadmin","diskshadow",
"esentutl","reg save","volume shadow copy","globalroot")
| project TimeGenerated, MACB, source, sourcetype, type, user, host, short, ['desc'], filename, extra
| order by TimeGenerated asc
```

#### 26. Evidence removal: deleted/cleared logs and forensic artifacts

```kusto
//Evidence removal: deleted/cleared logs and forensic artifacts
let P =
Plaso
| extend TimeGenerated = ['date']
| extend Text = strcat(" ", short, " ", ['desc'], " ", filename, " ", extra, " ")
| extend TextLower = tolower(Text);
P
| where TextLower has_any (
"wevtutil cl","clear-eventlog","remove-eventlog","auditpol /clear",
"del ","erase ","sdelete","cipher /w","fsutil usn deletejournal",
"ccleaner","bleachbit","cleanmgr","recent\\","prefetch","jumplist",
"automaticdestinations-ms","customdestinations-ms","powershell\\psreadline",
"consolehost_history.txt")
| project TimeGenerated, MACB, source, sourcetype, type, user, host, short, ['desc'], filename, extra
| order by TimeGenerated asc
```

#### 27. Recently created suspicious binaries/scripts

```kusto
//Recently created suspicious binaries/scripts
let P =
Plaso
| extend TimeGenerated = ['date']
| extend Text = strcat(" ", short, " ", ['desc'], " ", filename, " ", extra, " ")
| extend TextLower = tolower(Text);
P
| where source =~ "FILE"
| where type has "Creation" or MACB has "B"
| where TextLower has_any (".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".scr")
| where TextLower has_any ("\\users\\", "\\programdata\\", "\\windows\\temp\\", "\\temp\\", "\\appdata\\", "\\public\\", "\\perflogs\\")
| project TimeGenerated, MACB, sourcetype, type, user, host, filename, short, ['desc'], extra
| order by TimeGenerated asc
```

#### 28. Execution artifacts: Amcache, ShimCache, Prefetch, UserAssist

```kusto
//Execution artifacts: Amcache, ShimCache, Prefetch, UserAssist
let P =
Plaso
| extend TimeGenerated = ['date']
| extend Text = strcat(" ", short, " ", ['desc'], " ", filename, " ", extra, " ")
| extend TextLower = tolower(Text);
P
| where format has_any ("appcompatcache", "amcache", "prefetch", "userassist") 
   or sourcetype has_any ("AppCompatCache", "Amcache", "Prefetch", "UserAssist")
| where TextLower has_any (
"powershell","cmd.exe","rundll32","regsvr32","mshta","wscript","cscript",
"mimikatz","rubeus","sharphound","rclone","ngrok","procdump","psexec","paexec")
| project TimeGenerated, MACB, source, sourcetype, type, user, host, short, ['desc'], filename, extra
| order by TimeGenerated asc
```

#### 29. Persistence: Run keys, services, scheduled tasks, WMI

```kusto
//Persistence: Run keys, services, scheduled tasks, WMI
let P =
Plaso
| extend TimeGenerated = ['date']
| extend Text = strcat(" ", short, " ", ['desc'], " ", filename, " ", extra, " ")
| extend TextLower = tolower(Text);
P
| where TextLower has_any (
"\\run]", "\\runonce]", "currentversion\\run", "taskcache", "scheduled task",
"\\services\\", "imagepath", "servicedll", "winlogon", "shell", "userinit",
"wmipersistence", "__eventfilter", "commandlineeventconsumer", "filtertoconsumerbinding")
| where TextLower has_any (
"powershell","cmd.exe","wscript","cscript","mshta","rundll32","regsvr32",
"programdata","appdata","temp","public","users\\")
| project TimeGenerated, MACB, source, sourcetype, type, user, host, short, ['desc'], filename, extra
| order by TimeGenerated asc
```

#### 30. Browser downloads / URLs / potential payload retrieval

```kusto
//Browser downloads / URLs / potential payload retrieval
let P =
Plaso
| extend TimeGenerated = ['date']
| extend Text = strcat(" ", short, " ", ['desc'], " ", filename, " ", extra, " ")
| extend TextLower = tolower(Text);
P
| where sourcetype has_any ("Chrome", "Firefox", "Edge", "Typed URLs", "Internet Explorer")
   or format has_any ("chrome", "firefox", "edge", "typed_urls")
| where TextLower has_any (".exe", ".dll", ".ps1", ".zip", ".7z", ".rar", "pastebin", "githubusercontent", "raw.githubusercontent", "discord", "telegram", "transfer.sh", "anonfiles")
| project TimeGenerated, MACB, source, sourcetype, type, user, host, short, ['desc'], filename, extra
| order by TimeGenerated asc
```

#### 31. Suspicious file deletion / unallocated indicators

```kusto
//Suspicious file deletion / unallocated indicators
let P =
Plaso
| extend TimeGenerated = ['date']
| extend Text = strcat(" ", short, " ", ['desc'], " ", filename, " ", extra, " ")
| extend TextLower = tolower(Text);
P
| where source =~ "FILE"
| where TextLower has "is_allocated: false"
   or notes has_any ("Deleted", "deleted")
   or TextLower has_any ("$recycle.bin", "\\recycler\\")
| where TextLower has_any (".exe", ".dll", ".ps1", ".bat", ".cmd", ".zip", ".7z", ".rar", ".log", ".evtx", "ntds.dit", "lsass")
| project TimeGenerated, MACB, sourcetype, type, user, host, filename, short, ['desc'], extra
| order by TimeGenerated asc
```

#### 32. Timeline clustering around a hit

```kusto
//Timeline clustering around a hit
//After finding a suspicious timestamp, pivot like this:
let HitTime = datetime(2026-04-16 13:51:24);
Plaso
| extend TimeGenerated = ['date']
| where TimeGenerated between (HitTime - 15m .. HitTime + 15m)
| project TimeGenerated, MACB, source, sourcetype, type, user, host, short, ['desc'], filename, extra
| order by TimeGenerated asc
```

#### 33. Find rare programs from user-writable paths

```kusto
//Find rare programs from user-writable paths
let P =
Plaso
| extend TimeGenerated = ['date']
| extend Text = strcat(" ", short, " ", ['desc'], " ", filename, " ", extra, " ")
| extend TextLower = tolower(Text)
| extend Exe = extract(@"(?i)([a-z0-9_\-\. ]+\.exe)", 1, TextLower);
P
| where isnotempty(Exe)
| where TextLower has_any ("\\users\\", "\\programdata\\", "\\windows\\temp\\", "\\appdata\\local\\temp\\", "\\public\\")
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), Count=count(), Paths=make_set(filename, 10), Examples=make_set(short, 5) by Exe
| where Count < 10
| order by FirstSeen asc
```

**Happy hunting!**
