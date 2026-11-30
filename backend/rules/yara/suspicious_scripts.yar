rule PowerShell_Encoded_Download_Cradle
{
    meta:
        description = "PowerShell download cradle / encoded command"
        severity = "medium"
    strings:
        $ps = "powershell" nocase
        $c1 = "-enc" nocase
        $c2 = "-encodedcommand" nocase
        $c3 = "DownloadString(" nocase
        $c4 = "IEX(" nocase
        $c5 = "Invoke-Expression" nocase
    condition:
        $ps and 2 of ($c*)
}

rule Linux_Reverse_Shell
{
    meta:
        description = "Common bash/netcat reverse shell one-liners"
        severity = "high"
    strings:
        $r1 = /bash\s+-i\s+>&\s*\/dev\/tcp\/[0-9.]+\/[0-9]+/
        $r2 = /nc(at)?\s+(-e|-c)\s+\/bin\/(ba)?sh/
        $r3 = "/bin/sh -i" 
        $r4 = /mkfifo\s+\/tmp\/\w+;\s*nc/
    condition:
        any of them
}

rule Windows_PE_Executable
{
    meta:
        description = "Windows PE executable (policy: executables are quarantined)"
        severity = "low"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550
}
