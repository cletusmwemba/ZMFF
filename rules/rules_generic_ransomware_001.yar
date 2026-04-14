rule ZMFF_GENERIC_RANSOMWARE_TRADECRAFT
{
  meta:
    author = "ZMFF"
    description = "Detects common ransomware tradecraft strings"
    malware_type = "ransomware"
    family = "Generic Ransomware"
    family_label = "GENERIC_RANSOMWARE"
    reference = "https://github.com/Yara-Rules/rules"

  strings:
    $a = "vssadmin delete shadows" ascii wide nocase
    $b = "wbadmin delete catalog" ascii wide nocase
    $c = "bcdedit /set {default} recoveryenabled no" ascii wide nocase
    $d = "README-RECOVER" ascii wide nocase
    $e = "decryptor" ascii wide nocase
    $f = "your files have been encrypted" ascii wide nocase

  condition:
    3 of them
}
