/*
   Checker-Tool bundled YARA rules (written for this project).

   Deliberately few and conservative: each looks for a high-signal pattern.
   `checker update-rules` adds the YARA Forge "core" set for breadth.
   meta.score (0-100) is how strongly a match counts (weight file.yara_match x score/100).
*/

rule CT_EICAR_Test_File
{
    meta:
        description = "EICAR anti-virus test file (harmless; used to test detection)"
        score = 75
        author = "Checker-Tool"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule CT_PowerShell_Download_Execute
{
    meta:
        description = "PowerShell download-and-execute cradle"
        score = 70
        author = "Checker-Tool"
    strings:
        $ps = "powershell" nocase ascii wide
        $d1 = "DownloadString" nocase ascii wide
        $d2 = "DownloadFile" nocase ascii wide
        $d3 = "Invoke-WebRequest" nocase ascii wide
        $d4 = "Net.WebClient" nocase ascii wide
        $x1 = "IEX" nocase ascii wide fullword
        $x2 = "Invoke-Expression" nocase ascii wide
        $x3 = "Start-Process" nocase ascii wide
    condition:
        filesize < 20MB and $ps and any of ($d*) and any of ($x*)
}

rule CT_Credential_Dumper_Mimikatz
{
    meta:
        description = "Mimikatz credential dumper strings"
        score = 85
        author = "Checker-Tool"
    strings:
        $cmd = "sekurlsa::logonpasswords" nocase ascii wide
        $name = "mimikatz" nocase ascii wide
        $author = "gentilkiwi" ascii wide
        $mod1 = "kuhl_m_sekurlsa" ascii wide
        $mod2 = "kuhl_m_lsadump" ascii wide
    condition:
        $cmd or ($name and ($author or any of ($mod*)))
}

rule CT_Reverse_Shell_OneLiner
{
    meta:
        description = "Reverse-shell one-liner (bash /dev/tcp, netcat -e, or Python pty)"
        score = 70
        author = "Checker-Tool"
    strings:
        $bash1 = "/dev/tcp/" ascii
        $bash2 = "bash -i" ascii
        $nc = /\bnc(at)?(\.exe)? [^\n]{0,60}-e \/bin\/(ba)?sh/ ascii
        $py1 = "socket.socket" ascii
        $py2 = "pty.spawn" ascii
        $py3 = "os.dup2" ascii
    condition:
        filesize < 5MB and (($bash1 and $bash2) or $nc or all of ($py*))
}

rule CT_HTML_Smuggling
{
    meta:
        description = "HTML smuggling: base64 payload turned into a browser download"
        score = 60
        author = "Checker-Tool"
    strings:
        $blob = "new Blob(" nocase
        $url1 = "createObjectURL" nocase
        $url2 = "msSaveOrOpenBlob" nocase
        $dl = ".download" nocase
        $b64 = "atob(" nocase
    condition:
        filesize < 30MB and $blob and ($url1 or $url2) and $dl and $b64
}

rule CT_Chat_Exfiltration_Endpoint
{
    meta:
        description = "Hard-coded Telegram bot token or Discord webhook (stealers, phishing kits)"
        score = 55
        author = "Checker-Tool"
    strings:
        $tg = /api\.telegram\.org\/bot[0-9]{6,12}:[A-Za-z0-9_-]{30,}/ ascii wide
        $dc = /discord(app)?\.com\/api\/webhooks\/[0-9]{15,20}\/[A-Za-z0-9_-]{50,}/ ascii wide
    condition:
        any of them
}

rule CT_LNK_Launches_Interpreter
{
    meta:
        description = "Windows shortcut that launches a command interpreter"
        score = 60
        author = "Checker-Tool"
    strings:
        $ps = "powershell" nocase wide ascii
        $cmd = "cmd.exe" nocase wide ascii
        $mshta = "mshta" nocase wide ascii
        $wscript = "wscript" nocase wide ascii
    condition:
        uint32(0) == 0x0000004C and filesize < 5MB and any of them
}

rule CT_Cobalt_Strike_Beacon
{
    meta:
        description = "Cobalt Strike beacon artifacts"
        score = 80
        author = "Checker-Tool"
    strings:
        $dns = "%s.4%08x%08x%08x%08x%08x.%08x%08x%08x%08x%08x%08x%08x.%08x%08x%08x%08x%08x%08x%08x.%08x%08x%08x%08x%08x%08x%08x.%x%x.%s" ascii
        $pipe = "\\\\%s\\pipe\\msagent_%x" ascii
        $dll = "beacon.dll" ascii
        $loader = "ReflectiveLoader" ascii
    condition:
        2 of them
}
