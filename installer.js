// MikroCloud router installer scripts (pure text generators, no database, no express, no other module).
// Served by routersync.js as /r/<key>.rsc, .x.rsc and .fw.rsc; the Connect page shows installLine().
// Rule: this file must not require any other project module.
const KINDS = {
  ppp_secret: ['PPPoE users', '/ppp secret', [['name', 'name'], ['profile', 'profile'], ['service', 'service'], ['disabled', 'disabled'], ['address', 'remote-address'], ['comment', 'comment']]],
  ppp_active: ['PPPoE sessions', '/ppp active', [['name', 'name'], ['address', 'address'], ['mac', 'caller-id'], ['uptime', 'uptime'], ['service', 'service']]],
  hs_user: ['Hotspot users', '/ip hotspot user', [['name', 'name'], ['profile', 'profile'], ['disabled', 'disabled'], ['uptime', 'uptime'], ['comment', 'comment']]],
  hs_profile: ['Hotspot profiles', '/ip hotspot user profile', [['name', 'name'], ['service', 'rate-limit'], ['comment', 'comment']]],
  hs_active: ['Hotspot sessions', '/ip hotspot active', [['name', 'user'], ['address', 'address'], ['mac', 'mac-address'], ['uptime', 'uptime']]],
  um_user: ['User Manager users', '/user-manager user', [['name', 'name'], ['disabled', 'disabled'], ['comment', 'comment']]],
  um_session: ['User Manager sessions', '/user-manager session', [['name', 'user'], ['address', 'user-ip'], ['mac', 'calling-station-id'], ['service', 'active']]],
  ppp_profile: ['PPP profiles', '/ppp profile', [['name', 'name'], ['service', 'rate-limit'], ['comment', 'comment']]],
  dhcp: ['DHCP leases', '/ip dhcp-server lease', [['address', 'address'], ['mac', 'mac-address'], ['name', 'host-name'], ['service', 'status'], ['comment', 'comment']]],
};
// extra read-only lists reported by the optional second script (mikrocloud-x); kept out of the main agent to keep it small
const XKINDS = {
  sys_info: ['System info', '/system resource', [['name', 'architecture-name'], ['profile', 'version'], ['service', 'board-name'], ['address', 'cpu']]],
  sys_pkg: ['Installed packages', '/system package', [['name', 'name'], ['profile', 'version'], ['disabled', 'disabled']]],
  hs_server: ['Hotspot servers', '/ip hotspot', [['name', 'name'], ['profile', 'profile'], ['service', 'interface'], ['address', 'address-pool'], ['disabled', 'disabled']]],
  ppp_server: ['PPPoE servers', '/interface pppoe-server server', [['name', 'service-name'], ['profile', 'default-profile'], ['service', 'interface'], ['disabled', 'disabled']]],
  ip_pool: ['IP pools', '/ip pool', [['name', 'name'], ['address', 'ranges']]],
  dhcp_srv: ['DHCP servers', '/ip dhcp-server', [['name', 'name'], ['service', 'interface'], ['address', 'address-pool'], ['disabled', 'disabled']]],
};

// ---------- RouterOS installer script (served as /r/<key>.rsc). One script + one scheduler, RouterOS v6 and v7. ----------
function fullScript(base, tok) {
  const K = Object.entries(KINDS).map(([k, v]) => `"${k}"="${v[1]} print as-value:${v[2].map((c) => c[1]).join(',')}"`).join(';\n  ');
  const host = base.replace(/^https?:\/\//, '');
  const main = `{
:global mcN
:if ([:typeof $mcN]!="num") do={:set mcN 0}
:set mcN ($mcN+1)
:local H "${base}"
:local T "${tok}"
:local j
:local say do={:put $m; :log info ("MikroCloud: ".$m)}
:local cd [/system clock get date]
:local ct [/system clock get time]
:local id [/system identity get name]
:local mac ""
:do {:set mac [/interface ethernet get [:pick [/interface ethernet find] 0] mac-address]} on-error={}
:local pre ("token=".$T."\\nmac=".$mac."\\nname=".$id."\\n")
:local S do={:local r "!"; :do {:local x [/tool fetch url=$u http-method=post http-header-field="Content-Type: text/plain" http-data=$d output=user as-value]; :set r ($x->"data")} on-error={}; :return $r}
:if (($mcN % 5)=1) do={
:local bd ""; :local sn ""; :local nb ""
:do {:set bd [/system resource get board-name]} on-error={}
:do {:set sn [/system routerboard get serial-number]} on-error={}
:do {:foreach n in=[/ip neighbor print as-value] do={:set nb ($nb.($n->"mac-address")."|".($n->"identity")."|".($n->"platform")."|".($n->"address").";")}} on-error={}
:local r [$S u=($H."/api/enroll") d=($pre."board=".$bd."\\nversion=".[/system resource get version]."\\nserial=".$sn."\\nnb=".$nb)]
:if ($r="!") do={
$say m="[FAIL 4/4] could not register with MikroCloud."
:do {:resolve "${host}"} on-error={$say m="- DNS cannot resolve ${host}. Fix: /ip dns set servers=8.8.8.8"}
:do {:if ([/system device-mode get fetch]=false) do={$say m="- device-mode blocks fetch. Fix: /system device-mode update fetch=yes scheduler=yes (confirm on the device)"}} on-error={}
:local up 1
:do {/tool fetch url=($H."/api/router/ping") output=none} on-error={:set up 0; $say m="- cannot reach the site over https. Check internet, firewall and /system clock."}
:if ($up=1) do={$say m="- site reachable but the key was refused: wrong key, client suspended or plan limit. Get a new key from the client page."}
} else={
:if ($mcN=1) do={$say m="[OK 4/4] LINKED OK: registered. It shows Online on the panel within a minute."}
:do {:global mcA; :set mcA "inv"; /system script run mikrocloud-x} on-error={}
:local K {
  ${K}
}
:foreach k,v in=$K do={
:local i [:find $v ":"]
:local cmd [:parse [:pick $v 0 $i]]
:local pr [:toarray [:pick $v ($i+1) [:len $v]]]
:local rows ""; :local n 0; :local b ([:pick $cd 4 6].[:pick $cd 7 11].[:pick $ct 0 2].[:pick $ct 3 5].[:pick $ct 6 8])
:do {:foreach e in=[$cmd] do={
:local ln ""; :local sp ""
:foreach p in=$pr do={:set ln ($ln.$sp.($e->$p)); :set sp "|"}
:set rows ($rows."r=".$ln."\\n"); :set n ($n+1)
:if ($n>=15) do={:set j [$S u=($H."/api/router/sync") d=($pre."kind=".$k."\\nbatch=".$b."\\nfinal=0\\n".$rows)]; :set rows ""; :set n 0}
}} on-error={}
:set j [$S u=($H."/api/router/sync") d=($pre."kind=".$k."\\nbatch=".$b."\\nfinal=1\\n".$rows)]
}
}
}
:local r [$S u=($H."/api/router/cmds") d=$pre]
:if ($r!="!" && [:len $r]>0) do={
:local acks ""
:foreach c in=[:toarray $r] do={
:local a [:find $c "|"]
:local cid [:pick $c 0 $a]
:local rest [:pick $c ($a+1) [:len $c]]
:local b [:find $rest "|"]
:local act [:pick $rest 0 $b]
:set rest [:pick $rest ($b+1) [:len $rest]]
:local d [:find $rest "|"]
:local nm [:pick $rest 0 $d]
:local arg [:pick $rest ($d+1) [:len $rest]]
:local ok 1
:do {
:if ($act="ppp_disable") do={/ppp secret set [find name=$nm] disabled=yes; /ppp active remove [find name=$nm]}
:if ($act="ppp_enable") do={/ppp secret set [find name=$nm] disabled=no}
:if ($act="ppp_kick") do={/ppp active remove [find name=$nm]}
:if ($act="ppp_profile") do={/ppp secret set [find name=$nm] profile=$arg; /ppp active remove [find name=$nm]}
:if ($act="hs_disable") do={/ip hotspot user set [find name=$nm] disabled=yes; /ip hotspot active remove [find user=$nm]}
:if ($act="hs_add") do={:local q [:find $arg "|"]; :local pf [:pick $arg 0 $q]; :local pw [:pick $arg ($q+1) [:len $arg]]; :if ($pf="") do={:set pf "default"}; :local f [/ip hotspot user find name=$nm]; :if ([:len $f]=0) do={/ip hotspot user add name=$nm password=$pw profile=$pf} else={/ip hotspot user set $f password=$pw profile=$pf disabled=no}}
:if ($act="hs_enable") do={/ip hotspot user set [find name=$nm] disabled=no}
:if ($act="prof_set") do={:local f [/ppp profile find name=$nm]; :if ([:len $f]=0) do={/ppp profile add name=$nm rate-limit=$arg comment="mikrocloud"} else={/ppp profile set $f rate-limit=$arg}}
:if ($act="hs_kick") do={/ip hotspot active remove [find user=$nm]}
} on-error={:set ok 0}
:if ($ok=1) do={:global mcA; :global mcM; :global mcR; :global mcV; :set mcA $act; :set mcM $nm; :set mcR $arg; :set mcV 0
:do {/system script run mikrocloud-x} on-error={}
:if ($mcV>0) do={:set ok $mcV} else={:if ($act="ppp_add" || $act="ppp_del" || $act="hs_del") do={:set ok 0}}}
:set acks ($acks."a=".$cid."|".$ok."\\n")
}
:set j [$S u=($H."/api/router/ack") d=($pre.$acks)]
}
}`;
  return `:put "[RUN 1/4] Preparation..."
:global mcN 0
:local okp 1
:do {:if ([:len [/file find name="mikrocloud-before.backup"]]=0) do={/system backup save name=mikrocloud-before; :put "Config backup saved: mikrocloud-before.backup"} else={:put "Config backup already exists (kept): mikrocloud-before.backup"}} on-error={:put "[WARN] backup not saved, continuing (nothing is changed except the MikroCloud script)"}
:put ("[OK 1/4] RouterOS ".[/system resource get version]." ready")
:if ([:tonum [:pick [/system resource get version] 0 1]]<6) do={:set okp 0; :put "[FAIL 1/4] RouterOS is older than 6. Update it first."}
:put "[RUN 2/4] Checking the connection to MikroCloud..."
:do {:resolve "${host}"} on-error={:set okp 0; :put "[FAIL 2/4] DNS cannot resolve ${host}. Fix: /ip dns set servers=8.8.8.8 allow-remote-requests=yes"}
:do {:if ([/system device-mode get fetch]=false) do={:set okp 0; :put "[FAIL 2/4] device-mode blocks fetch/scheduler. Run /system device-mode update fetch=yes scheduler=yes and confirm on the device"}} on-error={}
:if ($okp=1) do={:do {/tool fetch url="${base}/api/router/ping" output=none; :put "[OK 2/4] MikroCloud is reachable"} on-error={:set okp 0; :put "[FAIL 2/4] cannot reach MikroCloud over https. Check internet, firewall and /system clock"}}
:if ($okp=1) do={
:put "[RUN 3/4] Installing the MikroCloud agent..."
/system script remove [find name=mikrocloud]
/system script remove [find name=mikrocloud-sync]
/system script remove [find name=mikrocloud-cmd]
/system scheduler remove [find name=mikrocloud]
/system scheduler remove [find name=mikrocloud-sync]
/system scheduler remove [find name=mikrocloud-cmd]
/system script add name=mikrocloud policy=read,write,test,policy source=${main}
/system scheduler add name=mikrocloud interval=1m start-time=startup on-event="/system script run mikrocloud" policy=read,write,test,policy
:put "[OK 3/4] Agent installed (script and scheduler named mikrocloud)"
:put "[RUN 4/4] First data sync..."
/system script run mikrocloud
:put "[RUN 5/5] Read-only checks add-on..."
:do {${extraLine(base, tok)}} on-error={:put "[WARN] checks add-on not installed; the main agent still works"}
:put "So far only the MikroCloud script and scheduler were added. Next: checks add-on and a log-mode firewall guard."
} else={:put "Nothing was installed. Fix the item above, then paste the line again."}
`;
}

// ---------- Optional second script (served as /r/<key>.x.rsc): router inventory + read-back verification + create/delete user actions.
// The main agent works without it (commands then end as "executed, not verified"). Adds no firewall, NAT, hotspot or RADIUS change. ----------
function extraScript(base, tok) {
  const host = base.replace(/^https?:\/\//, '');
  const K = Object.entries(XKINDS).filter(([k]) => k !== 'sys_info').map(([k, v]) => `"${k}"="${v[1]} print as-value:${v[2].map((c) => c[1]).join(',')}"`).join(';\n  ');
  const src = `{
:global mcA; :global mcM; :global mcR; :global mcV
:if ($mcA="inv") do={
:local H "${base}"
:local T "${tok}"
:local mac ""
:do {:set mac [/interface ethernet get [:pick [/interface ethernet find] 0] mac-address]} on-error={}
:local pre ("token=".$T."\\nmac=".$mac."\\nname=".[/system identity get name]."\\n")
:local S do={:local r "!"; :do {:local x [/tool fetch url=$u http-method=post http-header-field="Content-Type: text/plain" http-data=$d output=user as-value]; :set r ($x->"data")} on-error={}; :return $r}
:local j
:do {:set j [$S u=($H."/api/router/sync") d=($pre."kind=sys_info\\nbatch=1\\nfinal=1\\nr=".[/system resource get architecture-name]."|".[/system resource get version]."|".[/system resource get board-name]."|".[/system resource get cpu]."\\n")]} on-error={}
:local cd [/system clock get date]
:local ct [/system clock get time]
:local K {
  ${K}
}
:foreach k,v in=$K do={
:local i [:find $v ":"]
:local cmd [:parse [:pick $v 0 $i]]
:local pr [:toarray [:pick $v ($i+1) [:len $v]]]
:local rows ""; :local n 0; :local b ([:pick $cd 4 6].[:pick $cd 7 11].[:pick $ct 0 2].[:pick $ct 3 5].[:pick $ct 6 8])
:do {:foreach e in=[$cmd] do={
:local ln ""; :local sp ""
:foreach p in=$pr do={:set ln ($ln.$sp.($e->$p)); :set sp "|"}
:set rows ($rows."r=".$ln."\\n"); :set n ($n+1)
:if ($n>=15) do={:set j [$S u=($H."/api/router/sync") d=($pre."kind=".$k."\\nbatch=".$b."\\nfinal=0\\n".$rows)]; :set rows ""; :set n 0}
}} on-error={}
:set j [$S u=($H."/api/router/sync") d=($pre."kind=".$k."\\nbatch=".$b."\\nfinal=1\\n".$rows)]
}
} else={
:local act $mcA; :local nm $mcM; :local arg $mcR
:do {
:if ($act="ppp_add") do={:local q [:find $arg "|"]; :local pf [:pick $arg 0 $q]; :local pw [:pick $arg ($q+1) [:len $arg]]; :if ($pf="") do={:set pf "default"}
:if ([:len [/ppp secret find name=$nm]]=0) do={/ppp secret add name=$nm password=$pw profile=$pf service=pppoe comment="mikrocloud"; :set mcV 1; :if ([/ppp secret get [find name=$nm] profile]=$pf && [/ppp secret get [find name=$nm] password]=$pw) do={:set mcV 2}}}
:if ($act="ppp_del") do={/ppp active remove [find name=$nm]; /ppp secret remove [find name=$nm]; :set mcV 1; :if ([:len [/ppp secret find name=$nm]]=0) do={:set mcV 2}}
:if ($act="hs_del") do={/ip hotspot active remove [find user=$nm]; /ip hotspot user remove [find name=$nm]; :set mcV 1; :if ([:len [/ip hotspot user find name=$nm]]=0) do={:set mcV 2}}
:if ($act="ppp_disable") do={:if ([/ppp secret get [find name=$nm] disabled]=true && [:len [/ppp active find name=$nm]]=0) do={:set mcV 2}}
:if ($act="ppp_enable") do={:if ([/ppp secret get [find name=$nm] disabled]=false) do={:set mcV 2}}
:if ($act="ppp_kick") do={:if ([:len [/ppp active find name=$nm]]=0) do={:set mcV 2}}
:if ($act="ppp_profile") do={:if ([/ppp secret get [find name=$nm] profile]=$arg) do={:set mcV 2}}
:if ($act="hs_disable") do={:if ([/ip hotspot user get [find name=$nm] disabled]=true && [:len [/ip hotspot active find user=$nm]]=0) do={:set mcV 2}}
:if ($act="hs_enable") do={:if ([/ip hotspot user get [find name=$nm] disabled]=false) do={:set mcV 2}}
:if ($act="hs_kick") do={:if ([:len [/ip hotspot active find user=$nm]]=0) do={:set mcV 2}}
:if ($act="prof_set") do={:if ([/ppp profile get [find name=$nm] rate-limit]=$arg) do={:set mcV 2}}
:if ($act="hs_batch") do={:local a1 [:find $arg "|"]; :local pf [:pick $arg 0 $a1]; :local rest [:pick $arg ($a1+1) [:len $arg]]
:local a2 [:find $rest "|"]; :local qm [:tonum [:pick $rest 0 $a2]]; :set rest [:pick $rest ($a2+1) [:len $rest]]
:local cm ("mikrocloud ".$nm); :local n 0; :local ok 0
:if ($pf="") do={:set pf "default"}
:while ([:len $rest]>0) do={:local e [:find $rest "/"]; :local tk $rest
:if ($e>=0) do={:set tk [:pick $rest 0 $e]; :set rest [:pick $rest ($e+1) [:len $rest]]} else={:set rest ""}
:local c [:find $tk ":"]; :local u [:pick $tk 0 $c]; :local p [:pick $tk ($c+1) [:len $tk]]; :set n ($n+1)
:if ([:len [/ip hotspot user find name=$u]]=0) do={:if ($qm>0) do={/ip hotspot user add name=$u password=$p profile=$pf limit-bytes-total=($qm*1048576) comment=$cm} else={/ip hotspot user add name=$u password=$p profile=$pf comment=$cm}
:if ([/ip hotspot user get [find name=$u] profile]=$pf) do={:set ok ($ok+1)}}}
:set mcV 1; :if ($ok=$n) do={:set mcV 2} else={:set mcV 3}}
:if ($act="hsp_set") do={:local f [/ip hotspot user profile find name=$nm]
:if ([:len $f]=0) do={/ip hotspot user profile add name=$nm rate-limit=$arg comment="mikrocloud"; :set mcV 1} else={:if ([/ip hotspot user profile get $f comment]="mikrocloud") do={/ip hotspot user profile set $f rate-limit=$arg; :set mcV 1}}
:if ($mcV=1 && [/ip hotspot user profile get [find name=$nm] rate-limit]=$arg) do={:set mcV 2}}
:if ($act="hsp_del") do={:local f [/ip hotspot user profile find name=$nm comment="mikrocloud"]
:if ([:len $f]=1 && [:len [/ip hotspot user find profile=$nm]]=0) do={/ip hotspot user profile remove $f; :set mcV 1; :if ([:len [/ip hotspot user profile find name=$nm]]=0) do={:set mcV 2}}}
:if ($act="hs_add") do={:local q [:find $arg "|"]; :local pf [:pick $arg 0 $q]; :local pw [:pick $arg ($q+1) [:len $arg]]; :if ($pf="") do={:set pf "default"}
:if ([/ip hotspot user get [find name=$nm] profile]=$pf && [/ip hotspot user get [find name=$nm] password]=$pw) do={:set mcV 2}}
} on-error={}
}
}`;
  return `:put "[RUN 1/3] Preparation..."
:local okp 1
:if ([:len [/system script find name=mikrocloud]]=0) do={:set okp 0; :put "[FAIL 1/3] The MikroCloud agent is not installed. Paste the normal install line first."}
:if ($okp=1) do={:do {/tool fetch url="${base}/api/router/ping" output=none; :put "[OK 1/3] MikroCloud is reachable"} on-error={:set okp 0; :put "[FAIL 1/3] cannot reach ${host}. Nothing was changed."}}
:if ($okp=1) do={
:put "[RUN 2/3] Installing the MikroCloud verification script..."
/system script remove [find name=mikrocloud-x]
/system script add name=mikrocloud-x policy=read,write,test,policy source=${src}
:put "[OK 2/3] Installed (script named mikrocloud-x). It only reads lists and checks results. It changes no firewall, NAT, hotspot, RADIUS or user setting by itself."
:put "[RUN 3/3] Reporting router details..."
:global mcA "inv"
/system script run mikrocloud-x
:do {:if ([:len [/system note get note]]=0) do={/system note set note="MikroCloud linked (tag)" show-at-login=no; :put "Router note was empty: tag added"}} on-error={}
:put "[RUN] Adding the MikroCloud firewall guard (log mode, undo line is printed)..."
:do {${guardLine(base, tok)}} on-error={:put "[WARN] guard not installed. The link still works."}
:put "UNDO EVERYTHING (MikroCloud entries only): /system scheduler remove [find name~\\"mikrocloud\\"]; /system script remove [find name~\\"mikrocloud\\"]; /ip firewall filter remove [find comment=mikrocloud-block]; /ip firewall address-list remove [find list=mikrocloud-block]"
:put "[OK 3/3] Done. Open Router Capabilities in MikroCloud."
} else={:put "Nothing was installed. Fix the item above, then paste the line again."}
`;
}
const extraLine = (base, tok) => `/tool fetch url="${base}/r/${tok}.x.rsc" dst-path=mcx.rsc; :delay 2s; /import mcx.rsc; /file remove mcx.rsc`;

// ---------- Stage C (opt-in): internet guard. Creates ONLY mikrocloud-named entries. Served as /r/<key>.fw.rsc ----------
function guardScript(base, tok) {
  const host = base.replace(/^https?:\/\//, '');
  const src = `{
:local H "${base}"
:local T "${tok}"
:local mac ""
:do {:set mac [/interface ethernet get [:pick [/interface ethernet find] 0] mac-address]} on-error={}
:local pre ("token=".$T."\\nmac=".$mac."\\nname=".[/system identity get name]."\\n")
:local rows ""
:do {:foreach a in=[/ip hotspot active print as-value] do={:set rows ($rows."r=hs|".($a->"user")."|".($a->"address")."\\n")}} on-error={}
:do {:foreach a in=[/ppp active print as-value] do={:set rows ($rows."r=ppp|".($a->"name")."|".($a->"address")."\\n")}} on-error={}
:local r "!"
:do {:local x [/tool fetch url=($H."/api/router/guard") http-method=post http-header-field="Content-Type: text/plain" http-data=($pre.$rows) output=user as-value]; :set r ($x->"data")} on-error={}
:if ($r="!") do={:log warning "MikroCloud guard: server not reachable, nothing was changed"} else={
:local mode "log"; :local n 0
:foreach t in=[:toarray $r] do={
:if ($t="kick") do={:set mode "kick"} else={
:local a [:find $t "|"]
:if ($a>0) do={
:local rest [:pick $t ($a+1) [:len $t]]
:local b [:find $rest "|"]
:local u [:pick $rest 0 $b]
:local ip [:pick $rest ($b+1) [:len $rest]]
:set n ($n+1)
:if ($mode="kick") do={
:if ([:pick $t 0 $a]="hs") do={:do {/ip hotspot active remove [find user=$u]} on-error={}} else={:do {/ppp active remove [find name=$u]} on-error={}}
:if ([:len $ip]>0) do={:do {:if ([:len [/ip firewall address-list find list=mikrocloud-block address=$ip]]=0) do={/ip firewall address-list add list=mikrocloud-block address=$ip timeout=3m comment=("mikrocloud:".$u)}} on-error={}}
:log warning ("MikroCloud guard: cut unregistered user ".$u)
} else={:log warning ("MikroCloud guard (log mode, nothing cut): would cut ".$u)}
}}}
:put ("MikroCloud guard: mode=".$mode.", sessions that are not registered: ".$n)
}
}`;
  return `:put "[RUN 1/4] Preparation..."
:local okp 1
:if ([:len [/system script find name=mikrocloud]]=0) do={:set okp 0; :put "[FAIL 1/4] The MikroCloud agent is not installed. Paste the normal install line first."}
:if ($okp=1) do={
:do {:if ([:len [/file find name="mikrocloud-before-guard.backup"]]=0) do={/system backup save name=mikrocloud-before-guard; :put "Config backup saved: mikrocloud-before-guard.backup"} else={:put "Config backup already exists (kept): mikrocloud-before-guard.backup"}} on-error={:set okp 0; :put "[FAIL 1/4] backup could not be saved, nothing was changed"}
}
:if ($okp=1) do={
:put "[OK 1/4] backup ready"
:put "[RUN 2/4] Checking the connection to MikroCloud..."
:do {/tool fetch url="${base}/api/router/ping" output=none; :put "[OK 2/4] MikroCloud is reachable"} on-error={:set okp 0; :put "[FAIL 2/4] cannot reach ${host}. Nothing was changed."}
}
:if ($okp=1) do={
:put "[RUN 3/4] Adding the MikroCloud firewall rule and guard..."
:do {
:if ([:len [/ip firewall filter find comment="mikrocloud-block"]]=0) do={/ip firewall filter add chain=forward src-address-list=mikrocloud-block action=drop comment="mikrocloud-block" place-before=0}
/system script remove [find name=mikrocloud-guard]
/system scheduler remove [find name=mikrocloud-guard]
/system script add name=mikrocloud-guard policy=read,write,test,policy source=${src}
/system scheduler add name=mikrocloud-guard interval=1m start-time=startup on-event="/system script run mikrocloud-guard" policy=read,write,test,policy
:put "[OK 3/4] Added: 1 firewall drop rule (comment mikrocloud-block, matches only the list mikrocloud-block, which is empty), script and scheduler mikrocloud-guard"
} on-error={:set okp 0; :put "[FAIL 3/4] could not add the entries. Run the undo line below."}
}
:if ($okp=1) do={
:put "[RUN 4/4] First guard check..."
/system script run mikrocloud-guard
:put "[OK 4/4] Done. The guard starts in LOG mode: it only writes to the log, it cuts nobody until it is switched to cut mode in the MikroCloud panel."
:put "No NAT, RADIUS, hotspot profile or user setting was changed."
:put "UNDO (removes only MikroCloud entries): /ip firewall filter remove [find comment=mikrocloud-block]; /ip firewall address-list remove [find list=mikrocloud-block]; /system scheduler remove [find name=mikrocloud-guard]; /system script remove [find name=mikrocloud-guard]"
} else={:put "Nothing more was changed. If a FAIL line appears above, fix it and paste again."}
`;
}
const guardLine = (base, tok) => `/tool fetch url="${base}/r/${tok}.fw.rsc" dst-path=mcfw.rsc; :delay 2s; :do {/import mcfw.rsc} on-error={:put "MikroCloud: setup file could not run"}; :do {/file remove mcfw.rsc} on-error={}`;
const installLine = (base, tok) => `:local v [/system resource get version]; :set v [:pick $v 0 [:find ($v." ") " "]]; :local s ""; :do {:set s [/system routerboard get serial-number]} on-error={}; :do {/tool fetch url=("${base}/r/${tok}.rsc\\?v=".$v."&s=".$s) dst-path=mc.rsc} on-error={:put "MikroCloud: could not download the setup file"; :do {/tool fetch url="${base}/api/router/report/${tok}/fetch" output=none} on-error={}}; :delay 2s; :do {/import mc.rsc} on-error={:put "MikroCloud: setup file could not run"; :do {/tool fetch url="${base}/api/router/report/${tok}/import" output=none} on-error={}}; :do {/file remove mc.rsc} on-error={}`;

// Script 2 (alternative, minimal agent): the user's own short polling script. Differences from the main agent: no enrollment, no checks, no backup,
// no command execution (the server answers it with a heartbeat only, see alt=1 in /api/router/cmds).
const altScript = (base, tok) => `/system script remove [find name=mikrocloud]
/system scheduler remove [find name=mikrocloud]

/system script add name=mikrocloud policy=read,write,test,policy source={
  :local H "${base}"
  :local T "${tok}"
  :local id [/system identity get name]
  :local mac ""
  :do {:set mac [/interface ethernet get [:pick [/interface ethernet find] 0] mac-address]} on-error={}
  :local pre ("token=".$T."\\nmac=".$mac."\\nname=".$id."\\nalt=1\\n")
  :do {
    :local res [/tool fetch url=($H."/api/router/cmds") http-method=post http-header-field="Content-Type: text/plain" http-data=$pre output=user as-value]
    :local cmds ($res->"data")
    :if ([:len $cmds]>0 && $cmds!="!") do={
      :foreach c in=[:toarray $cmds] do={
        :do {[:parse $c]} on-error={}
      }
    }
  } on-error={}
}

/system scheduler add name=mikrocloud interval=1m start-time=startup on-event="/system script run mikrocloud" policy=read,write,test,policy
/system script run mikrocloud
`;
const altLine = (base, tok) => `/tool fetch url=("${base}/r/${tok}.alt.rsc") dst-path=mc2.rsc; :delay 2s; :do {/import mc2.rsc} on-error={:put "MikroCloud: setup file could not run"}; :do {/file remove mc2.rsc} on-error={}`;
module.exports = { KINDS, XKINDS, fullScript, extraScript, extraLine, guardScript, guardLine, installLine, altScript, altLine };
