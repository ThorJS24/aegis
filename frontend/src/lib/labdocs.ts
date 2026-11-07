/**
 * Manual pages for the lab terminal. `--help` shows the short form (summary, usage, options, one example); `man <command>` (Ubuntu),
 * `Get-Help <command>` (PowerShell) and `help <command>` (Command Prompt) show the whole page. Every example here runs in the lab.
 * s = one-line summary, d = description, o = options, e = examples [command, what it shows].
 */
export interface Doc { s: string; d: string; o?: [string, string][]; e?: [string, string][] }

export const DOCS: Record<string, Doc> = {
  /* Windows, Command Prompt and PowerShell native tools */
  sc: { s: "control Windows services", d: "Queries, stops and deletes services through the Service Control Manager. A worm that installs itself as a service is removed here. Stopping a service does not remove it: delete it too.", o: [["query <name>", "show whether it is RUNNING or STOPPED"], ["qc <name>", "show the program the service starts"], ["stop <name>", "stop it"], ["delete <name>", "remove it (takes effect once it is stopped)"]], e: [["sc query mssecsvc2.0", "is the worm's service there?"], ["sc stop mssecsvc2.0 && sc delete mssecsvc2.0", "stop and remove it"]] },
  tasklist: { s: "list running processes", d: "Shows every process with its id. Use the id with taskkill. An unfamiliar name using a lot of processor time is worth a look.", o: [["/v", "verbose columns"], ["/fi <filter>", "filter, for example \"imagename eq tasksche.exe\""]], e: [["tasklist", "all processes"], ["tasklist | findstr /i tasksche", "look for one name"]] },
  taskkill: { s: "end a process", d: "Ends a process by image name or id. End the malicious process before you delete its files, or the files stay locked.", o: [["/F", "force"], ["/IM <name>", "image name, for example tasksche.exe"], ["/PID <id>", "process id from tasklist or netstat -ano"]], e: [["taskkill /F /IM tasksche.exe", "end the dropped worm process"]] },
  netstat: { s: "show network connections", d: "Lists listening ports and live connections. With -o it shows the process id that owns each one, which ties a connection to a process.", o: [["-a", "all connections and listening ports"], ["-n", "numbers, no name lookups"], ["-o", "add the owning process id"]], e: [["netstat -ano", "connections with process ids"], ["netstat -an | findstr \":445\"", "who is on SMB"]] },
  netsh: { s: "network shell: adapters and the firewall", d: "Turns adapters on and off and adds firewall rules. Disabling the adapter cuts a host off the network while leaving it powered on, which keeps memory evidence.", o: [["interface set interface <name> enable|disable", "switch an adapter"], ["advfirewall firewall add rule name=.. dir=in|out action=block protocol=TCP localport=..", "add a block rule"], ["advfirewall firewall show rule name=all", "list rules"]], e: [["netsh interface set interface \"Ethernet\" disable", "isolate the host"], ["netsh advfirewall firewall add rule name=\"Block SMB inbound\" dir=in action=block protocol=TCP localport=445", "block SMB"]] },
  reg: { s: "read and change the registry", d: "Queries, adds and deletes registry values. Malware often persists in a Run key; policy settings such as turning SMBv1 off also live here.", o: [["query <key>", "list values"], ["add <key> /v <name> /t <type> /d <data> /f", "set a value"], ["delete <key> /v <name> /f", "remove a value"]], e: [["reg query HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "what starts at sign-in"]] },
  schtasks: { s: "scheduled tasks", d: "Lists and deletes scheduled tasks, another place malware persists. A task that runs a program from a user folder with a random name is suspect.", o: [["/query /fo LIST /v", "full detail"], ["/delete /tn <name> /f", "remove a task"]], e: [["schtasks /query /fo LIST /v", "every task and what it runs"]] },
  certutil: { s: "certificates and file hashes", d: "Here it is used to hash a file so you can look the hash up without ever running the file.", o: [["-hashfile <file> [MD5|SHA1|SHA256]", "print the hash"]], e: [["certutil -hashfile sample.exe SHA256", "hash the suspect file"]] },
  dir: { s: "list files", d: "Lists a folder. With /s it walks subfolders; /b prints bare names, which is handy for counting.", o: [["/s", "include subfolders"], ["/b", "bare format"]], e: [["dir D:\\*.WNCRY /s /b | find /c /v \"\"", "count encrypted files"]] },
  systeminfo: { s: "machine and update details", d: "Shows the OS and the list of installed hotfixes, so you can check that an update such as KB4012215 is present.", e: [["systeminfo | findstr /i \"KB4012\"", "is the MS17-010 update listed?"]] },
  net: { s: "network resources and accounts", d: "Drops mapped shares and sets a local account password. After a credential-stealing infection, reset the passwords used on the machine.", o: [["use * /delete /y", "drop all mapped drives"], ["user <name> *", "set a new password (prompts)"]], e: [["net use * /delete /y", "drop mapped shares"]] },
  dism: { s: "turn Windows features off", d: "Removes optional features such as the Telnet client or SMB1.", o: [["/online /Disable-Feature /FeatureName:<name>", "disable a feature"]], e: [["dism /online /Disable-Feature /FeatureName:TelnetClient", "remove Telnet"]] },
  vssadmin: { s: "volume shadow copies", d: "Shows whether restore points still exist. Ransomware deletes them so you cannot roll back.", o: [["list shadows", "list the copies"]], e: [["vssadmin list shadows", "any left?"]] },
  wevtutil: { s: "query the Windows event log", d: "Reads events. Event 7045 in the System log is a new service installation, where a worm's service appears.", o: [["qe <log> /q:<xpath> /c:<n> /f:text", "query events"]], e: [["wevtutil qe System /q:\"*[System[EventID=7045]]\" /c:5 /f:text", "newly installed services"]] },
  findstr: { s: "search for text", d: "Filters output or files for a string. Usually used after a pipe.", o: [["/i", "ignore case"], ["/c:\"text\"", "search for the exact phrase"]], e: [["netstat -an | findstr \":445\"", "keep only SMB lines"]] },
  ipconfig: { s: "show IP settings", d: "Shows the adapter state and addresses. A disconnected adapter shows Media disconnected.", e: [["ipconfig", "is the host still connected?"]] },
  ping: { s: "test reachability", d: "Sends echo requests. After isolating a host it should no longer get replies.", e: [["ping 10.0.0.1", "reach the gateway?"]] },
  "get-service": { s: "list services", d: "PowerShell view of services and their state.", o: [["-Name <name>", "one service"]], e: [["Get-Service mssecsvc2.0", "is the worm's service there?"]] },
  "stop-service": { s: "stop a service", d: "Stops a service. It does not delete it; use sc delete for that.", o: [["-Name <name>", "service name"]], e: [["Stop-Service -Name mssecsvc2.0", "stop the worm's service"]] },
  "get-process": { s: "list processes", d: "PowerShell view of processes. Sort by CPU to spot one that is working too hard.", o: [["-Name <name>", "one process"]], e: [["Get-Process | Sort-Object CPU -Descending | Select-Object -First 10", "the busiest ten"]] },
  "stop-process": { s: "end a process", d: "Ends a process by name or id.", o: [["-Name <name>", "by name"], ["-Id <pid>", "by id"], ["-Force", "no prompt"]], e: [["Stop-Process -Name tasksche -Force", "end the dropped process"]] },
  "get-nettcpconnection": { s: "list TCP connections", d: "Shows connections with the owning process id.", o: [["-State Established|Listen|SynSent", "filter by state"]], e: [["Get-NetTCPConnection -State Established", "live connections"]] },
  "get-filehash": { s: "hash a file", d: "Prints a file's hash. Hash a suspect file and look the hash up instead of running it.", o: [["-Algorithm SHA256|SHA1|MD5", "which hash"]], e: [["Get-FileHash .\\sample.exe -Algorithm SHA256", "hash the sample"]] },
  "get-childitem": { s: "list files", d: "Lists a folder (aliases: ls, dir, gci).", o: [["-Recurse", "include subfolders"], ["-Filter <pattern>", "match names"]], e: [["Get-ChildItem D:\\ -Recurse -Filter *.WNCRY | Measure-Object", "count encrypted files"]] },
  "disable-netadapter": { s: "turn a network adapter off", d: "Cuts the host off the network. Leave it powered on so memory evidence survives.", o: [["-Name <name>", "adapter name"], ["-Confirm:$false", "no prompt"]], e: [["Disable-NetAdapter -Name \"Ethernet\" -Confirm:$false", "isolate the host"]] },
  "enable-netadapter": { s: "turn a network adapter on", d: "Reconnects the host once it is clean.", o: [["-Name <name>", "adapter name"]], e: [["Enable-NetAdapter -Name \"Ethernet\"", "reconnect"]] },
  "get-netadapter": { s: "list network adapters", d: "Shows whether each adapter is Up or Disabled.", e: [["Get-NetAdapter", "is the host isolated?"]] },
  "new-netfirewallrule": { s: "add a firewall rule", d: "Adds a Windows Firewall rule. Blocking inbound 445 stops SMB worms reaching hosts that are not yet infected.", o: [["-DisplayName <n>", "rule name"], ["-Direction Inbound|Outbound", "which way"], ["-Protocol TCP -LocalPort <n>", "what to match"], ["-Action Block|Allow", "what to do"]], e: [["New-NetFirewallRule -DisplayName \"Block SMB inbound\" -Direction Inbound -Protocol TCP -LocalPort 445 -Action Block", "block SMB in"]] },
  "get-netfirewallrule": { s: "list firewall rules", d: "Shows the rules you added.", e: [["Get-NetFirewallRule", "what is blocked?"]] },
  "get-smbserverconfiguration": { s: "show SMB server settings", d: "EnableSMB1Protocol True means the legacy protocol WannaCry used is still on.", e: [["Get-SmbServerConfiguration | Select EnableSMB1Protocol", "is SMBv1 on?"]] },
  "set-smbserverconfiguration": { s: "change SMB server settings", d: "Turns SMBv1 off. This closes the door the worm used.", o: [["-EnableSMB1Protocol $false", "turn SMBv1 off"], ["-Force", "no prompt"]], e: [["Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force", "turn SMBv1 off"]] },
  "get-hotfix": { s: "list installed updates", d: "Checks whether a given update is installed.", o: [["-Id KB1,KB2", "look for specific updates"]], e: [["Get-HotFix -Id KB4012212,KB4012215,KB4012213", "is MS17-010 patched?"]] },
  "install-windowsupdate": { s: "install an update", d: "Installs a KB (needs the PSWindowsUpdate module). Patching is the real fix.", o: [["-KBArticleID <KB>", "which update"], ["-AcceptAll", "no prompt"]], e: [["Install-WindowsUpdate -KBArticleID KB4012215 -AcceptAll", "install the MS17-010 update"]] },
  "start-mpscan": { s: "scan with Microsoft Defender", d: "Runs a scan and remediates what it finds. Run it again afterwards: a clean second scan is how you confirm the machine is clean.", o: [["-ScanType QuickScan|FullScan", "how deep"]], e: [["Start-MpScan -ScanType FullScan", "full scan"]] },
  "get-mpthreatdetection": { s: "list Defender detections", d: "Shows what Defender has already detected on this machine.", e: [["Get-MpThreatDetection", "what did it find?"]] },
  "test-netconnection": { s: "test a TCP port", d: "Checks whether a host accepts connections on a port. Run it only on your own network.", o: [["-Port <n>", "which port"]], e: [["Test-NetConnection 192.168.1.50 -Port 23", "does it answer on Telnet?"]] },
  "get-itemproperty": { s: "read registry values", d: "Lists the values under a registry path, for example the Run key.", e: [["Get-ItemProperty HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "what starts at sign-in"]] },
  "get-scheduledtask": { s: "list scheduled tasks", d: "Shows tasks; filter out Microsoft's to see what else is scheduled.", e: [["Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' }", "non-Microsoft tasks"]] },
  "get-winevent": { s: "read event logs", d: "Queries events. 4104 is a PowerShell script block, 4625 a failed sign-in.", o: [["-FilterHashtable @{LogName=..; Id=..}", "which events"], ["-MaxEvents <n>", "how many"]], e: [["Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 10", "failed sign-ins"]] },
  "disable-windowsoptionalfeature": { s: "remove a Windows feature", d: "Removes a feature such as SMB1Protocol or TelnetClient. A restart finishes it.", o: [["-Online -FeatureName <name>", "which feature"]], e: [["Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol", "remove SMBv1"]] },
  "set-mppreference": { s: "change Defender settings", d: "Turns on attack-surface-reduction rules, such as the one that stops Office starting child processes.", o: [["-AttackSurfaceReductionRules_Ids <guid> -AttackSurfaceReductionRules_Actions Enabled", "turn a rule on"]], e: [["Set-MpPreference -AttackSurfaceReductionRules_Ids D4F940AB-401B-4EFC-AADC-AD5F3C50688A -AttackSurfaceReductionRules_Actions Enabled", "block Office child processes"]] },
  /* Ubuntu */
  sha256sum: { s: "compute or check SHA-256 hashes", d: "Hash a suspect file and look the hash up. With -c it checks a list of hashes, which is how you verify a backup before restoring from it.", o: [["-c <file>", "check hashes listed in a file"]], e: [["sha256sum sample.exe", "hash the sample"], ["sha256sum -c backup-manifest.sha256", "verify the backup"]] },
  md5sum: { s: "compute MD5 hashes", d: "Older, weaker hash; still accepted by VirusTotal's search box.", e: [["md5sum sample.exe", "hash the sample"]] },
  clamscan: { s: "scan files with ClamAV", d: "Scans a file or folder against the signature database. Report first and keep a copy before you remove anything: removal destroys evidence.", o: [["-r", "recurse into folders"], ["--infected", "print only infected files"], ["--remove[=yes|no]", "delete infected files (default no)"]], e: [["clamscan --infected demo-samples/eicar-test.txt", "scan the EICAR test file"], ["clamscan -r --infected --remove=no /mnt/evidence", "scan a disk image, report only"]] },
  freshclam: { s: "update ClamAV signatures", d: "Downloads the latest signatures. Run it before a scan so new families are known.", e: [["freshclam", "update"]] },
  nmap: { s: "scan hosts and ports", d: "Finds open ports and, with scripts, known weaknesses. Run it only on networks you own or may test.", o: [["-p <ports>", "which ports"], ["--open", "show only open ones"], ["--script <name>", "run a script, for example smb-vuln-ms17-010"]], e: [["nmap -p 445 --script smb-vuln-ms17-010 10.0.0.0/24", "find unpatched SMB hosts"], ["nmap -p 23,2323 --open 192.168.1.0/24", "find Telnet devices"]] },
  ss: { s: "show sockets", d: "Lists connections and listeners with the owning process. A flood of outbound SYN-SENT is a scanning bot.", o: [["-t -u -l -n -p -a", "tcp, udp, listening, numeric, process, all"]], e: [["ss -tunap | head -30", "connections with processes"]] },
  ip: { s: "show or change network links", d: "Brings an interface up or down. Down isolates a host while leaving it running.", o: [["a", "list addresses"], ["link set <if> up|down", "switch an interface"]], e: [["sudo ip link set eth0 down", "isolate the host"]] },
  ufw: { s: "simple firewall", d: "Allows and denies ports. Deny what should not be exposed, such as 445 and Telnet.", o: [["status", "show rules"], ["deny <port>/tcp", "block a port"], ["default deny incoming", "block everything unasked"]], e: [["sudo ufw deny 445/tcp", "refuse SMB"]] },
  iptables: { s: "packet filter", d: "Drops traffic by chain. FORWARD affects what passes through a gateway, OUTPUT what this machine sends.", o: [["-L -n", "list rules"], ["-I FORWARD -s <ip> -j DROP", "block one device"], ["-A OUTPUT -p tcp -m multiport --dports 23,2323 -j DROP", "stop Telnet scans out"]], e: [["sudo iptables -I FORWARD -s 192.168.1.50 -j DROP", "isolate a device"]] },
  systemctl: { s: "control services", d: "Starts, stops and disables services. Disable what should not run, such as Telnet.", o: [["status <unit>", "state"], ["disable --now <unit>", "stop and keep it off"]], e: [["sudo systemctl disable --now telnet.socket", "turn Telnet off"]] },
  tcpdump: { s: "capture packets", d: "Shows traffic matching a filter, for example scan attempts on Telnet ports.", o: [["-nn", "no name lookups"], ["-c <n>", "stop after n packets"], ["-i <if>", "interface"]], e: [["sudo tcpdump -nn -c 20 -i eth0 'tcp dst port 23 or tcp dst port 2323'", "watch for Telnet scans"]] },
  apt: { s: "package manager", d: "Updates the package list, upgrades packages and installs software. Patching is the real fix.", o: [["update", "refresh the list"], ["upgrade -y", "install updates"], ["list --upgradable", "what is out of date"], ["install -y <pkg>", "install a package"]], e: [["sudo apt update && sudo apt upgrade -y", "patch the host"]] },
  grep: { s: "search text", d: "Prints lines that match. Works on files and after a pipe.", o: [["-i", "ignore case"], ["-v", "invert"], ["-n", "line numbers"]], e: [["grep \"Failed password\" /var/log/auth.log | tail -20", "recent failed SSH logins"]] },
  ls: { s: "list files", d: "Lists a folder.", o: [["-l", "long format"], ["-a", "include hidden files"]], e: [["ls -l ~/Downloads", "downloaded files"]] },
  cat: { s: "print a file", d: "Prints a text file.", e: [["cat /etc/samba/smb.conf", "is SMB1 allowed?"]] },
  cd: { s: "change folder", d: "Moves to another folder. Tab completes names.", e: [["cd Downloads", "go there"]] },
  ps: { s: "list processes", d: "Shows running processes.", e: [["ps aux", "all processes"]] },
  reboot: { s: "restart the machine", d: "Clears anything that lives only in memory, such as Mirai. It returns within minutes if the default password and open Telnet remain, so harden first.", e: [["sudo reboot", "restart"]] },
  python: { s: "run Python", d: "In the lab it can run the repo's sample generator, which writes the inert EICAR test file and synthetic events.", e: [["python tools/make_demo_samples.py demo-samples", "create the demo files"]] },
};


export const docFor = (name: string): Doc | undefined => DOCS[name.toLowerCase()];

/** The short form for `--help`: summary, options, one example. */
export function shortHelp(name: string, usage: string): string[] {
  const d = docFor(name);
  const out = [`${name} - ${d?.s ?? "a lab command"}`, "", `usage: ${usage}`];
  if (d?.o?.length) out.push("", "options:", ...d.o.map(([f, t]) => `  ${f}\n      ${t}`));
  if (d?.e?.length) out.push("", "example:", `  ${d.e[0][0]}`, `      ${d.e[0][1]}`);
  out.push("", `more: ${name === name.toLowerCase() ? `man ${name}` : `Get-Help ${name}`}`);
  return out;
}

/** The whole page for `man`, `Get-Help` and `help <command>`. */
export function manPage(name: string, usage: string, sh: "ps" | "cmd" | "bash"): string[] {
  const d = docFor(name);
  const head = sh === "bash" ? ["NAME", `    ${name} - ${d?.s ?? "a lab command"}`, "", "SYNOPSIS", `    ${usage}`] : ["NAME", `    ${name}`, "", "SYNOPSIS", `    ${usage}`];
  const out = [...head];
  if (d) out.push("", "DESCRIPTION", `    ${d.d}`);
  if (d?.o?.length) out.push("", sh === "bash" ? "OPTIONS" : "PARAMETERS", ...d.o.flatMap(([f, t]) => [`    ${f}`, `        ${t}`]));
  if (d?.e?.length) out.push("", "EXAMPLES", ...d.e.flatMap(([c, t]) => [`    ${c}`, `        ${t}`]));
  return out;
}
