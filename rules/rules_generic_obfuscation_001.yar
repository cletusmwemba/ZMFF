rule ZMFF_GENERIC_SCRIPT_OBFUSCATION
{
  meta:
    author = "ZMFF"
    description = "Detects common PowerShell or script obfuscation indicators"
    malware_type = "trojan"
    family = "Generic Obfuscation"
    family_label = "GENERIC_OBFUSCATION"
    reference = "https://github.com/Neo23x0/signature-base"

  strings:
    $a = "FromBase64String" ascii wide nocase
    $b = "Invoke-Expression" ascii wide nocase
    $c = "New-Object Net.WebClient" ascii wide nocase
    $d = "DownloadString(" ascii wide nocase
    $e = "powershell -enc" ascii wide nocase
    $f = "IEX(" ascii wide nocase

  condition:
    3 of them
}
