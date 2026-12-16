// Fixed vocabulary for endpoint process observations in upstream detection analytics.
const analyticPatterns = {
  certutil:['Windows',['certutil.exe'],/\bcertutil(?:\.exe)?\b/i,['-urlcache','-decode','-decodehex']],
  bitsadmin:['Windows',['bitsadmin.exe'],/\bbitsadmin(?:\.exe)?\b/i,['/transfer','/addfile']],
  wevtutil:['Windows',['wevtutil.exe'],/\bwevtutil(?:\.exe)?\b/i,[' cl ',' clear-log ',' sl ',' set-log ']],
  vssadmin:['Windows',['vssadmin.exe'],/\bvssadmin(?:\.exe)?\b/i,['shadow','resize']],
  wbadmin:['Windows',['wbadmin.exe'],/\bwbadmin(?:\.exe)?\b/i,['delete','catalog']],
  schtasks:['Windows',['schtasks.exe'],/\bschtasks(?:\.exe)?\b/i,['/create','/change','/run','/delete']],
  regsvr32:['Windows',['regsvr32.exe'],/\bregsvr32(?:\.exe)?\b/i,['.sct','scrobj.dll','http:','https:']],
  mshta:['Windows',['mshta.exe'],/\bmshta(?:\.exe)?\b/i,['.hta','javascript:','vbscript:','http:','https:']],
  rundll32:['Windows',['rundll32.exe'],/\brundll32(?:\.exe)?\b/i,['comsvcs.dll','javascript:','\\Temp\\','\\AppData\\']],
  esentutl:['Windows',['esentutl.exe'],/\besentutl(?:\.exe)?\b/i,['ntds.dit','/y']],
  procdump:['Windows',['procdump.exe','procdump64.exe'],/\bprocdump(?:64)?(?:\.exe)?\b/i,['lsass','-ma']],
  ntdsutil:['Windows',['ntdsutil.exe'],/\bntdsutil(?:\.exe)?\b/i,[' ifm ','create full','ntds']],
  reg:['Windows',['reg.exe'],/\breg\.exe\b/i,[' query ',' save ',' add ',' delete ']],
  auditpol:['Windows',['auditpol.exe'],/\bauditpol(?:\.exe)?\b/i,['/set','/clear','/remove']],
  netsh:['Windows',['netsh.exe'],/\bnetsh(?:\.exe)?\b/i,['advfirewall','portproxy','wlan',' winsock ']],
  powershell:['Windows',['powershell.exe','powershell_ise.exe','pwsh.exe'],/\b(?:powershell(?:_ise)?|pwsh)(?:\.exe)?\b/i,['-encodedcommand','DownloadString','DownloadFile','Invoke-WebRequest','FromBase64String','Set-MpPreference','Add-MpPreference','Register-ScheduledTask','New-Service','Set-Service']],
  sc:['Windows',['sc.exe'],/\bsc\.exe\b/i,[' create ',' config ',' start ',' stop ',' delete ']],
  wmic:['Windows',['wmic.exe'],/\bwmic(?:\.exe)?\b/i,['process call','shadowcopy',' /node:',' startup ']],
  robocopy:['Windows',['robocopy.exe'],/\brobocopy(?:\.exe)?\b/i,[]],
  runas:['Windows',['runas.exe'],/\brunas(?:\.exe)?\b/i,['/netonly','/savecred']],
  rclone:['Windows|Linux|macOS',['rclone.exe','rclone'],/\brclone(?:\.exe)?\b/i,[]],
  azcopy:['Windows|Linux|macOS',['azcopy.exe','azcopy'],/\bazcopy(?:\.exe)?\b/i,[]],
  ngrok:['Windows|Linux|macOS',['ngrok.exe','ngrok'],/\bngrok(?:\.exe)?\b/i,[]],
  ssh:['Linux|macOS|Windows',['ssh','ssh.exe'],/\b(?:openssh|ssh)(?:\.exe)?\b/i,[' -L ',' -R ',' -D ','ProxyCommand','ControlMaster']],
  curl:['Linux|macOS|Windows',['curl','curl.exe'],/\bcurl(?:\.exe)?\b/i,[' --upload-file ',' -X POST ',' --data ',' --data-binary ',' --output ']],
  systemctl:['Linux',['systemctl'],/\bsystemctl\b/i,[' enable ',' disable ',' stop ',' restart ',' daemon-reload ']],
  launchctl:['macOS',['launchctl'],/\blaunchctl\b/i,[' bootstrap ',' bootout ',' load ',' unload ']],
  auditctl:['Linux',['auditctl'],/\bauditctl\b/i,[' -D',' -e ']],
  journalctl:['Linux',['journalctl'],/\bjournalctl\b/i,['--vacuum','--rotate']],
  security:['macOS',['security'],/\bsecurity(?:\s+find-|\s+dump-keychain|\s+add-trusted-cert)/i,['find-generic-password','find-internet-password','dump-keychain','add-trusted-cert']],
  osascript:['macOS',['osascript'],/\bosascript\b/i,[' -e ','do shell script','JavaScript']],
  docker:['Linux|Windows|macOS|Containers',['docker','docker.exe'],/\bdocker(?:\.exe)?\b/i,[' exec ',' attach ',' socket ','--privileged','--pid=host']],
  kubectl:['Linux|Windows|macOS|Containers',['kubectl','kubectl.exe'],/\bkubectl(?:\.exe)?\b/i,[' exec ',' port-forward ',' get secret',' create ',' proxy ',' apply ']],
  system_profiler:['macOS',['system_profiler'],/\bsystem_profiler\b/i,[]],
  setfattr:['Linux',['setfattr'],/\bsetfattr\b/i,[]],
  chattr:['Linux',['chattr'],/\bchattr\b/i,[]],
  klist:['Linux|Windows|macOS',['klist','klist.exe'],/\bklist(?:\.exe)?\b/i,[]]
};
function analyticMatches(description, platforms) {
  const text=description.toLowerCase();
  return Object.entries(analyticPatterns).flatMap(([key,[supported,,binary,argumentsToMatch]])=>{
    if (!platforms.some(p=>supported.split('|').includes(p)) || !binary.test(description)) return [];
    if (!argumentsToMatch.length) return [[key,[]]];
    const matches=argumentsToMatch.filter(arg=>text.includes(arg.trim().toLowerCase()));
    return matches.length?[[key,matches]]:[];
  });
}
if (typeof module !== 'undefined') module.exports = analyticMatches;
