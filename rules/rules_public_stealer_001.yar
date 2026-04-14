rule ZMFF_PUBLIC_STEALER_BEHAVIORAL_STRINGS
{
  meta:
    author = "ZMFF"
    description = "Detects public credential stealer tradecraft strings for triage"
    malware_type = "spyware"
    family = "Generic Stealer"
    family_label = "GENERIC_STEALER"

  strings:
    $a = "Login Data" ascii wide
    $b = "Local State" ascii wide
    $c = "System.Net.Mail" ascii wide
    $d = "Mozilla\\Firefox\\Profiles" ascii wide
    $e = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders" ascii wide

  condition:
    uint16(0) == 0x5A4D and 3 of them
}
