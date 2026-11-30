rule PHP_Webshell_Generic
{
    meta:
        description = "PHP code executing request-controlled input"
        severity = "high"
    strings:
        $php = "<?php" nocase
        $exec1 = /(eval|assert|system|shell_exec|passthru|exec|popen)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/ nocase
        $exec2 = /eval\s*\(\s*(base64_decode|gzinflate|str_rot13)\s*\(/ nocase
    condition:
        $php and any of ($exec*)
}

rule JSP_Webshell_Runtime_Exec
{
    meta:
        description = "JSP page executing request parameters"
        severity = "high"
    strings:
        $a = "Runtime.getRuntime().exec(" nocase
        $b = "request.getParameter(" nocase
    condition:
        all of them
}
